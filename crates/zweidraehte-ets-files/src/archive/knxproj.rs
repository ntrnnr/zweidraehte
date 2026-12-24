use std::collections::BTreeMap;
use std::io::{Cursor, Read};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use sha2::Sha256;
use zip::result::ZipError;

use crate::installation::{EtsInstallation, InstallationError, read_installations};
use crate::schema::{CatalogKnx, HardwareKnx, Knx, ProjectKnx};
use crate::xml;

use super::knxprod::application_program_id;
use super::{ArchiveError, RawArchive};

/// Typed, preservation-safe view over a `.knxproj` archive.
#[derive(Debug, Clone)]
pub struct KnxprojArchive {
    raw: RawArchive,
}

/// One project in a `.knxproj`, read for an import.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct EtsProject {
    pub name: String,
    /// The number in its identifier `P-0193`, which is hexadecimal.
    pub number: u16,
    pub installations: Vec<EtsInstallation>,
}

/// Why a project in an archive could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EtsProjectError {
    #[error("the file holds no project")]
    NoProject,
    #[error("the file holds several projects: {}", .0.join(", "))]
    SeveralProjects(Vec<String>),
    #[error("the project is protected by a password")]
    PasswordNeeded,
    #[error("the password is wrong")]
    WrongPassword,
    #[error(transparent)]
    Archive(#[from] ArchiveError),
    #[error("cannot read {path}")]
    Document {
        path: String,
        #[source]
        source: InstallationError,
    },
}

/// The files of one project, by their paths in its directory.
type ProjectFiles = BTreeMap<String, Vec<u8>>;

impl KnxprojArchive {
    /// Read the project in this archive. Its files are in a directory such as
    /// `P-0193/`, or in an archive `P-0193.zip` of their own if a password
    /// protects them.
    pub fn read_project(&self, password: Option<&str>) -> Result<EtsProject, EtsProjectError> {
        let id = self.project_id()?;
        let files = self.project_files(&id, password)?;

        let name = files.get("project.xml").map(|bytes| project_name(&id, bytes)).transpose()?.flatten();
        let mut installations = Vec::new();
        for (file, bytes) in &files {
            let is_installation =
                file.strip_suffix(".xml").is_some_and(|stem| stem.chars().all(|digit| digit.is_ascii_digit()));
            if !is_installation {
                continue;
            }

            let path = format!("{id}/{file}");
            let source =
                std::str::from_utf8(bytes).map_err(|source| ArchiveError::Utf8 { path: path.clone(), source })?;
            let read = read_installations(source).map_err(|source| EtsProjectError::Document { path, source })?;
            installations.extend(read);
        }

        Ok(EtsProject {
            name: name.unwrap_or_else(|| id.clone()),
            number: id.strip_prefix("P-").and_then(|number| u16::from_str_radix(number, 16).ok()).unwrap_or(0),
            installations,
        })
    }

    fn project_id(&self) -> Result<String, EtsProjectError> {
        let mut ids: Vec<_> = self
            .raw
            .entries()
            .iter()
            .filter_map(|entry| {
                let (id, _) = entry.path().split_once('/').or_else(|| entry.path().split_once(".zip"))?;
                id.starts_with("P-").then(|| id.to_owned())
            })
            .collect();
        ids.sort();
        ids.dedup();

        match (ids.pop(), ids.is_empty()) {
            (None, _) => Err(EtsProjectError::NoProject),
            (Some(id), true) => Ok(id),
            (Some(id), false) => {
                ids.push(id);
                Err(EtsProjectError::SeveralProjects(ids))
            }
        }
    }

    fn project_files(&self, id: &str, password: Option<&str>) -> Result<ProjectFiles, EtsProjectError> {
        if let Some(inner) = self.raw.entry(&format!("{id}.zip")) {
            return protected_files(inner.bytes(), password);
        }

        let directory = format!("{id}/");
        let files = self.raw.entries().iter().filter(|entry| !entry.is_directory());

        Ok(files
            .filter_map(|entry| Some((entry.path().strip_prefix(&directory)?.to_owned(), entry.bytes().to_vec())))
            .collect())
    }

    /// The products in this archive, as one package without a signature for
    /// each manufacturer.
    ///
    /// A project has no catalogue, and [`PackageStore`](super::PackageStore)
    /// selects a product through one. The one made here has an entry for each
    /// product with each program its hardware is bound to.
    #[cfg(feature = "signing")]
    pub fn product_packages(&self) -> Result<Vec<Vec<u8>>, ArchiveError> {
        use crate::signing::synthesize_catalogue_xml;

        let mut packages = Vec::new();
        for path in self.hardware_document_paths() {
            let Some(manufacturer) = path.strip_suffix("Hardware.xml").filter(|directory| directory.starts_with("M-"))
            else {
                continue;
            };

            let mut package = RawArchive::empty();
            if let Some(master) = self.raw.entry("knx_master.xml") {
                package.upsert(master.path(), master.bytes().to_vec());
            }
            for entry in self.raw.entries() {
                if entry.path().starts_with(manufacturer) && !entry.is_directory() {
                    package.upsert(entry.path(), entry.bytes().to_vec());
                }
            }

            let catalogue = format!("{manufacturer}Catalog.xml");
            if package.entry(&catalogue).is_none() {
                let hardware = self.raw.entry(path).expect("the path is one of an entry").bytes();
                let hardware = std::str::from_utf8(hardware)
                    .map_err(|source| ArchiveError::Utf8 { path: path.to_owned(), source })?;
                let document = synthesize_catalogue_xml(hardware, "Products").map_err(ArchiveError::Signing)?;
                package.upsert(catalogue, document.into_bytes());
            }

            packages.push(package.to_bytes()?);
        }

        Ok(packages)
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, ArchiveError> {
        Ok(Self { raw: RawArchive::open(path)? })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ArchiveError> {
        Ok(Self { raw: RawArchive::from_bytes(bytes)? })
    }

    pub fn raw_archive(&self) -> &RawArchive {
        &self.raw
    }

    pub fn into_raw_archive(self) -> RawArchive {
        self.raw
    }

    /// All known project metadata documents, including nested project roots.
    pub fn project_document_paths(&self) -> impl Iterator<Item = &str> {
        self.raw
            .entries()
            .iter()
            .map(|entry| entry.path())
            .filter(|path| *path == "project.xml" || path.ends_with("/project.xml"))
    }

    /// Installation/topology documents (`0.xml`, `1.xml`, ...), kept separate
    /// from metadata because a project may contain several installations.
    pub fn topology_document_paths(&self) -> impl Iterator<Item = &str> {
        self.raw.entries().iter().map(|entry| entry.path()).filter(|path| {
            let Some((_, file)) = path.rsplit_once('/') else { return false };
            file.strip_suffix(".xml").is_some_and(|stem| stem.chars().all(|character| character.is_ascii_digit()))
        })
    }

    /// Manufacturer application-program documents carried by the project.
    pub fn application_program_document_paths(&self) -> impl Iterator<Item = &str> {
        self.raw.entries().iter().map(|entry| entry.path()).filter(|path| application_program_id(path).is_some())
    }

    pub fn parse_application_program_document(&self, path: &str) -> Result<Knx, ArchiveError> {
        self.parse_xml(path)
    }

    pub fn replace_application_program_document(&mut self, path: &str, document: &Knx) -> Result<(), ArchiveError> {
        if application_program_id(path).is_none() {
            return Err(ArchiveError::MissingEntry(path.to_owned()));
        }
        self.replace_xml(path, document)
    }

    pub fn hardware_document_paths(&self) -> impl Iterator<Item = &str> {
        self.raw
            .entries()
            .iter()
            .map(|entry| entry.path())
            .filter(|path| *path == "Hardware.xml" || path.ends_with("/Hardware.xml"))
    }

    pub fn parse_hardware_document(&self, path: &str) -> Result<HardwareKnx, ArchiveError> {
        self.parse_xml(path)
    }

    pub fn replace_hardware_document(&mut self, path: &str, document: &HardwareKnx) -> Result<(), ArchiveError> {
        if !self.hardware_document_paths().any(|candidate| candidate == path) {
            return Err(ArchiveError::MissingEntry(path.to_owned()));
        }
        self.replace_xml(path, document)
    }

    pub fn catalogue_document_paths(&self) -> impl Iterator<Item = &str> {
        self.raw
            .entries()
            .iter()
            .map(|entry| entry.path())
            .filter(|path| *path == "Catalog.xml" || path.ends_with("/Catalog.xml"))
    }

    pub fn parse_catalogue_document(&self, path: &str) -> Result<CatalogKnx, ArchiveError> {
        self.parse_xml(path)
    }

    pub fn replace_catalogue_document(&mut self, path: &str, document: &CatalogKnx) -> Result<(), ArchiveError> {
        if !self.catalogue_document_paths().any(|candidate| candidate == path) {
            return Err(ArchiveError::MissingEntry(path.to_owned()));
        }
        self.replace_xml(path, document)
    }

    pub fn parse_project_document(&self, path: &str) -> Result<ProjectKnx, ArchiveError> {
        let entry = self.raw.entry(path).ok_or_else(|| ArchiveError::MissingEntry(path.to_owned()))?;
        let source = std::str::from_utf8(entry.bytes())
            .map_err(|source| ArchiveError::Utf8 { path: path.to_owned(), source })?;
        xml::from_str(source).map_err(|error| match error {
            xml::XmlError::Deserialize(source) => ArchiveError::Xml { path: path.to_owned(), source },
            xml::XmlError::Serialize(_) => unreachable!("parsing cannot return a serialization error"),
        })
    }

    pub fn replace_project_document(&mut self, path: &str, document: &ProjectKnx) -> Result<(), ArchiveError> {
        self.replace_xml(path, document)
    }

    /// Write an unsigned or unmodified archive.
    ///
    /// A dirty signed archive returns [`ArchiveError::SigningRequired`]; use
    /// [`to_signed_bytes`](Self::to_signed_bytes) so stale packaging metadata
    /// cannot escape accidentally.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ArchiveError> {
        self.raw.to_bytes()
    }

    /// Refresh directory signatures and write an edited signed archive.
    #[cfg(feature = "signing")]
    pub fn to_signed_bytes(&self, key: &crate::signing::ConverterKey) -> Result<Vec<u8>, ArchiveError> {
        super::signed_archive_bytes(&self.raw, key)
    }

    fn parse_xml<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, ArchiveError> {
        let entry = self.raw.entry(path).ok_or_else(|| ArchiveError::MissingEntry(path.to_owned()))?;
        let source = std::str::from_utf8(entry.bytes())
            .map_err(|source| ArchiveError::Utf8 { path: path.to_owned(), source })?;
        xml::from_str(source).map_err(|error| match error {
            xml::XmlError::Deserialize(source) => ArchiveError::Xml { path: path.to_owned(), source },
            xml::XmlError::Serialize(_) => unreachable!("parsing cannot return a serialization error"),
        })
    }

    fn replace_xml<T: serde::Serialize>(&mut self, path: &str, document: &T) -> Result<(), ArchiveError> {
        let source = xml::to_string(document).map_err(|error| match error {
            xml::XmlError::Serialize(source) => ArchiveError::XmlSerialize { path: path.to_owned(), source },
            xml::XmlError::Deserialize(_) => unreachable!("serialization cannot return a parse error"),
        })?;
        self.raw.replace(path, source.into_bytes())
    }
}

/// `Project/ProjectInformation/@Name`. Read apart from
/// [`ProjectKnx`], which has attributes that older files lack.
fn project_name(id: &str, document: &[u8]) -> Result<Option<String>, ArchiveError> {
    #[derive(serde::Deserialize)]
    struct Root {
        #[serde(rename = "Project")]
        project: Project,
    }
    #[derive(serde::Deserialize)]
    struct Project {
        #[serde(rename = "ProjectInformation")]
        information: Option<Information>,
    }
    #[derive(serde::Deserialize)]
    struct Information {
        #[serde(rename = "@Name")]
        name: Option<String>,
    }

    let path = format!("{id}/project.xml");
    let source = std::str::from_utf8(document).map_err(|source| ArchiveError::Utf8 { path: path.clone(), source })?;
    let root: Root = quick_xml::de::from_str(source.trim_start_matches('\u{feff}'))
        .map_err(|source| ArchiveError::Xml { path, source })?;

    Ok(root.project.information.and_then(|information| information.name).filter(|name| !name.is_empty()))
}

/// The files in the archive of a protected project.
fn protected_files(archive: &[u8], password: Option<&str>) -> Result<ProjectFiles, EtsProjectError> {
    let zip_error = |error| EtsProjectError::Archive(ArchiveError::Zip(error));
    let mut zip = zip::ZipArchive::new(Cursor::new(archive)).map_err(zip_error)?;

    // Newer files are encrypted with a key made from the password, older ones
    // with the password itself. The first file tells which one it is.
    let candidates = password.map(|password| [archive_password(password), password.to_owned()]);
    let mut accepted: Option<Option<&String>> = None;
    let mut files = ProjectFiles::new();

    for index in 0..zip.len() {
        let tried = match (&accepted, &candidates) {
            (Some(accepted), _) => vec![*accepted],
            (None, Some(candidates)) => candidates.iter().map(Some).collect(),
            (None, None) => vec![None],
        };

        let mut read = None;
        for password in tried {
            let member = match password {
                Some(password) => zip.by_index_decrypt(index, password.as_bytes()),
                None => zip.by_index(index),
            };
            let mut member = match member {
                Ok(member) => member,
                Err(ZipError::InvalidPassword) => continue,
                Err(ZipError::UnsupportedArchive(ZipError::PASSWORD_REQUIRED)) => {
                    return Err(EtsProjectError::PasswordNeeded);
                }
                Err(error) => return Err(zip_error(error)),
            };

            // The check ahead of the content lets some wrong passwords pass,
            // and those fail in it.
            let (path, is_file, mut bytes) = (member.name().to_owned(), member.is_file(), Vec::new());
            if !is_file || member.read_to_end(&mut bytes).is_ok() {
                read = Some((path, is_file.then_some(bytes), password));
                break;
            }
        }

        let (path, bytes, password) = read.ok_or(EtsProjectError::WrongPassword)?;
        if let Some(bytes) = bytes {
            accepted = Some(password);
            files.insert(path, bytes);
        }
    }

    Ok(files)
}

/// The password of a protected project's archive: 32 octets derived from what
/// the user typed, as Base64.
fn archive_password(password: &str) -> String {
    const SALT: &[u8] = b"21.project.ets.knx.org";
    const ITERATIONS: u32 = 65_536;

    let typed: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut key = [0; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(&typed, SALT, ITERATIONS, &mut key);

    BASE64.encode(key)
}

#[cfg(all(test, feature = "signing"))]
mod tests {
    use std::io::{Cursor, Write};

    use super::*;
    use crate::project::{KnxprojBuilder, ProjectDefinition};
    use crate::signing::ConverterKey;

    fn fixture() -> Vec<u8> {
        let documents =
            KnxprojBuilder::new(ProjectDefinition::new("Before")).generate().expect("project documents generate");
        let application = xml::to_string(&Knx::default()).expect("application document serializes");
        let hardware = xml::to_string(&HardwareKnx::default()).expect("hardware document serializes");
        let catalogue = xml::to_string(&CatalogKnx::default()).expect("catalogue document serializes");
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        for (path, contents) in [
            ("P-0001/project.xml", documents.project_xml.as_bytes()),
            ("P-0001/0.xml", documents.topology_xml.as_bytes()),
            ("P-0001/future.bin", b"unknown".as_slice()),
            ("P-0001.signature", b"old-signature".as_slice()),
            ("M-00FA/M-00FA_A-0001-01-0000.xml", application.as_bytes()),
            ("M-00FA/Hardware.xml", hardware.as_bytes()),
            ("M-00FA/Catalog.xml", catalogue.as_bytes()),
            ("M-00FA/future.bin", b"manufacturer-unknown".as_slice()),
            ("M-00FA.signature", b"old-manufacturer-signature".as_slice()),
        ] {
            writer.start_file(path, options).expect("entry starts");
            writer.write_all(contents).expect("entry writes");
        }
        writer.finish().expect("archive finishes").into_inner()
    }

    /// An archive with `files`, encrypted with `password` where there is one.
    fn zipped(files: &[(&str, &[u8])], password: Option<&str>) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (path, contents) in files {
            let options = zip::write::SimpleFileOptions::default();
            let options = match password {
                Some(password) => options.with_aes_encryption(zip::AesMode::Aes256, password),
                None => options,
            };
            writer.start_file(*path, options).expect("entry starts");
            writer.write_all(contents).expect("entry writes");
        }

        writer.finish().expect("archive finishes").into_inner()
    }

    const PROJECT: &[u8] =
        br#"<KNX xmlns="http://knx.org/xml/project/13"><Project Id="P-01DE"><ProjectInformation Name="School" /></Project></KNX>"#;
    const INSTALLATION: &[u8] = br#"<KNX xmlns="http://knx.org/xml/project/13"><Project Id="P-01DE"><Installations><Installation Name="North wing" /></Installations></Project></KNX>"#;

    #[test]
    fn a_protected_project_opens_with_its_password_only() {
        let files: &[(&str, &[u8])] = &[("project.xml", PROJECT), ("0.xml", INSTALLATION)];
        assert_eq!(archive_password("open sesame"), "FTHVJDUcSgO8aFJhKQ/Sh1rAZsMdHBcCzkPFTmWmSLI=");

        for password in [archive_password("open sesame"), "open sesame".to_owned()] {
            let outer = zipped(&[("P-01DE.zip", &zipped(files, Some(&password)))], None);
            let archive = KnxprojArchive::from_bytes(&outer).expect("archive opens");

            assert!(matches!(archive.read_project(None), Err(EtsProjectError::PasswordNeeded)));
            assert!(matches!(archive.read_project(Some("sesame")), Err(EtsProjectError::WrongPassword)));

            let project = archive.read_project(Some("open sesame")).expect("the password is right");
            assert_eq!((project.name.as_str(), project.number), ("School", 0x01de));
            assert_eq!(project.installations[0].name, "North wing");
        }
    }

    #[test]
    fn a_file_without_exactly_one_project_is_refused() {
        let read = |files: &[(&str, &[u8])]| {
            KnxprojArchive::from_bytes(&zipped(files, None)).expect("archive opens").read_project(None)
        };

        assert!(matches!(read(&[("knx_master.xml", b"<KNX/>")]), Err(EtsProjectError::NoProject)));
        let several = read(&[("P-0001/0.xml", INSTALLATION), ("P-0002/0.xml", INSTALLATION)]);
        assert!(matches!(several, Err(EtsProjectError::SeveralProjects(ids)) if ids == ["P-0001", "P-0002"]));
    }

    #[test]
    fn edited_projects_require_and_refresh_the_directory_signature() {
        let mut archive = KnxprojArchive::from_bytes(&fixture()).expect("project opens");
        assert_eq!(archive.topology_document_paths().collect::<Vec<_>>(), ["P-0001/0.xml"]);
        assert_eq!(archive.application_program_document_paths().collect::<Vec<_>>(), [
            "M-00FA/M-00FA_A-0001-01-0000.xml"
        ]);
        assert_eq!(archive.hardware_document_paths().collect::<Vec<_>>(), ["M-00FA/Hardware.xml"]);
        assert_eq!(archive.catalogue_document_paths().collect::<Vec<_>>(), ["M-00FA/Catalog.xml"]);
        archive.parse_application_program_document("M-00FA/M-00FA_A-0001-01-0000.xml").expect("application parses");
        let mut project = archive.parse_project_document("P-0001/project.xml").expect("metadata parses");
        project.project.project_information.as_mut().expect("metadata exists").name = "After".to_owned();
        archive.replace_project_document("P-0001/project.xml", &project).expect("metadata replaces");

        assert!(matches!(archive.to_bytes(), Err(ArchiveError::SigningRequired)));
        let key_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join("converter_key.xml");
        let key = ConverterKey::from_file(key_path).expect("converter key loads");
        let bytes = archive.to_signed_bytes(&key).expect("archive re-signs");
        let rewritten = RawArchive::from_bytes(&bytes).expect("rewrite opens");
        assert_eq!(rewritten.entry("P-0001/future.bin").expect("unknown remains").bytes(), b"unknown");
        assert_eq!(
            rewritten.entry("M-00FA/future.bin").expect("manufacturer unknown remains").bytes(),
            b"manufacturer-unknown"
        );
        assert_ne!(rewritten.entry("P-0001.signature").expect("signature remains").bytes(), b"old-signature");
        assert_ne!(
            rewritten.entry("M-00FA.signature").expect("manufacturer signature remains").bytes(),
            b"old-manufacturer-signature"
        );
    }
}
