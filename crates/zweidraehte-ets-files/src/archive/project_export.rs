//! A `.knxproj` with a project and the products it uses.
//!
//! ```mermaid
//! flowchart LR
//!     packages[product packages] --> merge[one directory for each manufacturer]
//!     project[project] --> documents[project directory]
//!     merge --> sign[signatures] --> file[.knxproj]
//!     documents --> sign
//! ```
//!
//! A project has only the products that are in it, so what else a package has
//! is left out. Products of a manufacturer can come from several packages, and
//! their documents then become one.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Write};

use serde::Serialize;
use zip::write::SimpleFileOptions;
use zip::{AesMode, ZipWriter};

use super::knxproj::archive_password;
use super::{ArchiveError, EtsProject, PackageCatalogLeaf, RawArchive};
use crate::element::{DocumentError, Element};
use crate::installation::{WriteError, write_information, write_installation};
use crate::schema::schema_version_from_namespace;
use crate::signing::{ConverterKey, SigningError, sign_directory_contents};

/// The products that a project uses of one package.
#[derive(Debug, Clone, Copy)]
pub struct UsedProducts<'p> {
    pub package: &'p RawArchive,
    pub leaves: &'p [&'p PackageCatalogLeaf],
}

/// Why a project could not be put into an archive.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProjectExportError {
    /// The Master Data comes from the packages of the products.
    #[error("a project without devices has no Master Data and cannot be exported")]
    NoProducts,
    #[error("{path} is missing from the package of {product}")]
    Missing { product: String, path: String },
    #[error("cannot read {path}")]
    Document {
        path: String,
        #[source]
        source: DocumentError,
    },
    #[error(transparent)]
    Installation(#[from] WriteError),
    #[error(transparent)]
    Signing(#[from] SigningError),
    #[error(transparent)]
    Archive(#[from] ArchiveError),
}

/// The files of a directory, by their paths in it.
type Files = BTreeMap<String, Vec<u8>>;

/// The archive with `project` and the products it uses. With a `password`,
/// nobody can read the project itself without it. The products are not
/// protected.
pub fn write_project(
    project: &EtsProject,
    products: &[UsedProducts<'_>],
    password: Option<&str>,
    key: &ConverterKey,
) -> Result<Vec<u8>, ProjectExportError> {
    let id = project.id();
    let mut archive = Files::new();
    archive.insert("knx_master.xml".to_owned(), master_data(products)?);

    for (manufacturer, files) in manufacturers(products)? {
        archive.insert(format!("{manufacturer}.signature"), signature(&files, key)?);
        archive.extend(files.into_iter().map(|(path, bytes)| (format!("{manufacturer}/{path}"), bytes)));
    }

    // The documents come last, so that no file of the project takes their
    // place.
    let mut files = project.files.clone();
    let mut last_puid = 0;
    for installation in &project.installations {
        let (document, puid) = write_installation(&id, installation)?;
        files.insert(format!("{}.xml", installation.number), document.into_bytes());
        last_puid = last_puid.max(puid);
    }
    files.insert("project.xml".to_owned(), write_information(&id, &project.information, last_puid).into_bytes());

    // The signature is over the files as they are without the password.
    archive.insert(format!("{id}.signature"), signature(&files, key)?);
    archive.insert(format!("{id}.info"), summary(project, password.is_some()).into_bytes());
    match password {
        Some(password) => {
            archive.insert(format!("{id}.zip"), zipped(&files, Some(&archive_password(password)))?);
        }
        None => archive.extend(files.into_iter().map(|(path, bytes)| (format!("{id}/{path}"), bytes))),
    }

    Ok(zipped(&archive, None)?)
}

fn zipped(files: &Files, password: Option<&str>) -> Result<Vec<u8>, ArchiveError> {
    let mut options = SimpleFileOptions::default();
    if let Some(password) = password {
        options = options.with_aes_encryption(AesMode::Aes256, password);
    }

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (path, bytes) in files {
        writer.start_file(path, options)?;
        writer.write_all(bytes)?;
    }

    Ok(writer.finish()?.into_inner())
}

fn signature(files: &Files, key: &ConverterKey) -> Result<Vec<u8>, SigningError> {
    let files: Vec<_> = files.iter().map(|(path, bytes)| (path.clone(), bytes.as_slice())).collect();

    sign_directory_contents(&files, key).map(String::into_bytes)
}

/// What a list of projects shows of this one without opening it.
fn summary(project: &EtsProject, is_password_protected: bool) -> String {
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Summary<'p> {
        project_guid: Option<&'p str>,
        project_name: &'p str,
        is_password_protected: bool,
    }

    let summary = Summary {
        project_guid: project.information.guid.as_deref(),
        project_name: &project.name,
        is_password_protected,
    };

    serde_json::to_string_pretty(&summary).expect("texts and a switch are JSON").replace('\n', "\r\n")
}

// ================================================================================
// Products
// ================================================================================

/// The newest Master Data of all packages.
fn master_data(products: &[UsedProducts<'_>]) -> Result<Vec<u8>, ProjectExportError> {
    const PATH: &str = "knx_master.xml";
    let mut newest: Option<(u32, &[u8])> = None;

    for used in products {
        let Some(entry) = used.package.entry(PATH) else { continue };
        let version = Element::first(text(PATH, entry.bytes())?, "MasterData")
            .map_err(|source| ProjectExportError::Document { path: PATH.to_owned(), source })?
            .and_then(|master| master.attributes.get("Version")?.parse().ok())
            .unwrap_or(0);
        if newest.is_none_or(|(known, _)| version > known) {
            newest = Some((version, entry.bytes()));
        }
    }

    newest.map(|(_, bytes)| bytes.to_vec()).ok_or(ProjectExportError::NoProducts)
}

/// The directory of each manufacturer, by its identifier.
fn manufacturers(products: &[UsedProducts<'_>]) -> Result<BTreeMap<String, Files>, ProjectExportError> {
    let mut directories: BTreeMap<String, Files> = BTreeMap::new();
    let mut documents: BTreeMap<(String, &str), Element> = BTreeMap::new();

    for used in products {
        // A program can be in the directory of another manufacturer than its
        // product.
        let mut pictures: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for leaf in used.leaves {
            pictures.entry(&leaf.manufacturer_id).or_default();
            for program in leaf.application_program_ids() {
                let file = format!("{program}.xml");
                let entries = used.package.entries().iter();
                let (entry, directory) = entries
                    .filter_map(|entry| Some((entry, entry.path().strip_suffix(&file)?.strip_suffix('/')?)))
                    .next()
                    .ok_or_else(|| missing(leaf, &file))?;

                pictures.entry(directory).or_default().extend(baggage_references(text(entry.path(), entry.bytes())?));
                directories.entry(directory.to_owned()).or_default().insert(file, entry.bytes().to_vec());
            }
        }

        for (manufacturer, mut pictures) in pictures {
            let read = |file: &str| {
                let path = format!("{manufacturer}/{file}");
                used.package.entry(&path).map(|entry| document(&path, entry.bytes())).transpose()
            };
            let leaves: Vec<_> = used.leaves.iter().filter(|leaf| leaf.manufacturer_id == manufacturer).collect();

            for (file, keep) in [("Hardware.xml", keep_hardware as Keep), ("Catalog.xml", keep_catalogue)] {
                let Some(mut document) = read(file)? else {
                    match leaves.first() {
                        Some(leaf) => return Err(missing(leaf, file)),
                        None => continue,
                    }
                };
                keep(&mut document, &leaves);
                keep_translations(&mut document);
                document.each_value(&mut |_, value| pictures.extend(baggages_in(value)));
                merge_into(&mut documents, manufacturer, file, document);
            }

            if let Some(mut list) = read("Baggages.xml")? {
                let mut paths = Vec::new();
                list.retain(&mut |element| {
                    let is_kept = element.attributes.get("Id").is_none_or(|id| pictures.contains(id));
                    if is_kept && element.name == "Baggage" {
                        paths.push(baggage_path(element));
                    }
                    is_kept
                });

                let files = directories.entry(manufacturer.to_owned()).or_default();
                for path in &paths {
                    // Some packages have files in their list that they do not
                    // have.
                    if let Some(entry) = used.package.entry(&format!("{manufacturer}/{path}")) {
                        files.entry(path.clone()).or_insert_with(|| entry.bytes().to_vec());
                    }
                }
                if !paths.is_empty() {
                    merge_into(&mut documents, manufacturer, "Baggages.xml", list);
                }
            }
        }
    }

    for ((manufacturer, file), document) in documents {
        let source = document.to_document();
        directories.entry(manufacturer).or_default().insert(file.to_owned(), source.into_bytes());
    }

    Ok(directories)
}

type Keep = fn(&mut Element, &[&&PackageCatalogLeaf]);

/// Keep the hardware of `leaves`, with the products and the bindings to a
/// program that are used of it.
fn keep_hardware(document: &mut Element, leaves: &[&&PackageCatalogLeaf]) {
    let products: BTreeSet<_> = leaves.iter().map(|leaf| leaf.product_id.as_str()).collect();
    let bindings: BTreeSet<_> = leaves.iter().map(|leaf| leaf.hardware2program_id.as_str()).collect();
    let hardware: BTreeSet<_> = leaves.iter().map(|leaf| leaf.hardware_id.as_str()).collect();

    document.retain(&mut |element| {
        let Some(id) = element.attributes.get("Id") else { return true };

        // The list of all hardware has the name of its items, and no
        // identifier.
        match element.name.as_str() {
            "Hardware" => hardware.contains(id.as_str()),
            "Product" => products.contains(id.as_str()),
            "Hardware2Program" => bindings.contains(id.as_str()),
            _ => true,
        }
    });
}

/// Keep the entries of `leaves`, with the sections that they are in.
fn keep_catalogue(document: &mut Element, leaves: &[&&PackageCatalogLeaf]) {
    let used: BTreeSet<_> =
        leaves.iter().map(|leaf| (Some(leaf.product_id.as_str()), Some(leaf.hardware2program_id.as_str()))).collect();

    document.retain(&mut |element| {
        let value = |attribute| element.attributes.get(attribute).map(String::as_str);
        match element.name.as_str() {
            "CatalogItem" => used.contains(&(value("ProductRefId"), value("Hardware2ProgramRefId"))),
            "CatalogSection" => {
                element.children.iter().any(|child| ["CatalogItem", "CatalogSection"].contains(&child.name.as_str()))
            }
            _ => true,
        }
    });
}

/// Drop the translations of what is not in `document` any more.
fn keep_translations(document: &mut Element) {
    let mut ids = BTreeSet::new();
    document.each_value(&mut |attribute, value| {
        if attribute == "Id" {
            ids.insert(value.to_owned());
        }
    });

    document.retain(&mut |element| match element.name.as_str() {
        "TranslationElement" => element.attributes.get("RefId").is_some_and(|id| ids.contains(id)),
        "TranslationUnit" | "Language" | "Languages" => !element.children.is_empty(),
        _ => true,
    });
}

/// Add `document` to the one that `manufacturer` has of this name. The newer
/// schema gives the document its version.
///
/// TODO: A few attributes have another name in schemas before version 20, and
/// keep the old one here. The hash of such a product does not match then.
fn merge_into<'f>(
    documents: &mut BTreeMap<(String, &'f str), Element>,
    manufacturer: &str,
    file: &'f str,
    mut document: Element,
) {
    let version = |document: &Element| {
        let root = document.children.first()?;
        schema_version_from_namespace(root.attributes.get("xmlns")?)
    };

    let known = documents.entry((manufacturer.to_owned(), file)).or_default();
    if version(&document) > version(known) {
        std::mem::swap(known, &mut document);
    }
    known.merge(document);
}

/// The path of a file in the directory of its manufacturer.
fn baggage_path(baggage: &Element) -> String {
    let value = |attribute| baggage.attributes.get(attribute).map_or("", String::as_str);

    match value("TargetPath") {
        "" => format!("Baggages/{}", value("Name")),
        directory => format!("Baggages/{directory}/{}", value("Name")),
    }
}

/// The identifiers of the files that an application program refers to. They
/// are in many places of it, so this takes them from any quoted text.
fn baggage_references(program: &str) -> impl Iterator<Item = String> {
    program.split('"').flat_map(baggages_in)
}

fn baggages_in(value: &str) -> impl Iterator<Item = String> {
    value.split_whitespace().filter(|word| word.contains("_BG-")).map(str::to_owned)
}

fn missing(leaf: &PackageCatalogLeaf, path: &str) -> ProjectExportError {
    ProjectExportError::Missing { product: leaf.name.clone(), path: path.to_owned() }
}

fn document(path: &str, bytes: &[u8]) -> Result<Element, ProjectExportError> {
    Element::parse(text(path, bytes)?).map_err(|source| ProjectExportError::Document { path: path.to_owned(), source })
}

fn text<'b>(path: &str, bytes: &'b [u8]) -> Result<&'b str, ArchiveError> {
    std::str::from_utf8(bytes).map_err(|source| ArchiveError::Utf8 { path: path.to_owned(), source })
}
