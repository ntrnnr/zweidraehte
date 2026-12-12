//! Repackaging existing manufacturer content as a converter-signed `.knxprod`.
//!
//! ETS embeds every product a project uses in the `.knxproj`, but not as an
//! importable package: the manufacturer directory has no `Catalog.xml`, every
//! `RegistrationInfo` is stripped, the hardware is cut down to what the
//! project instantiates, and the directory is signed with the converter key.
//! Turning that back into a `.knxprod` therefore needs a catalogue and fresh
//! registration signatures.
//!
//! Unlike [`create_knxprod`](super::create_knxprod), which signs content this
//! crate generated, repackaging keeps every application program byte for
//! byte. A vendor's `ApplicationProgram/@Hash` is not the SHA1 of attributes
//! that the generator writes: MT emits a 16-octet digest whose first and last
//! octet also form the program ID's suffix (`…_A-0457-10-06BC` for
//! `06…BC`). Recomputing it would break that link and change every hash
//! derived from it, so the vendor hash is fed into the `Hardware2Program`
//! hash chain as declared.
//!
//! TODO: Establish how MT derives the 16-octet digest. It is not MD5 of the
//! program document, with or without its `Hash` and ID suffix.

use std::collections::HashMap;

use quick_xml::Reader;
use quick_xml::events::Event;

use super::packager::{SignedApplications, extract_app_program_hashes, write_knxprod};
use super::signatures::extract_attrs;
use super::{ConverterKey, SigningConfig, verify_hardware_xml};
use crate::master_data::MasterDataSource;
use crate::schema::{Catalog, CatalogItem, CatalogKnx, CatalogManufacturer, CatalogManufacturerData, CatalogSection};
use crate::signing::SigningError;

// ================================================================================
// Catalogue synthesis
// ================================================================================

/// Build a `Catalog.xml` offering every product with every program its
/// hardware binds.
///
/// A project export carries no catalogue, but ETS and the project import
/// both select a device through a `CatalogItem` naming a `Product` and a
/// `Hardware2Program`. One flat section, named `section_name`, holds an item
/// for each such pair. Hardware without a `Hardware2Program` contributes
/// nothing: the export dropped the relations the project did not use, and a
/// product offered without its program could not be configured.
///
/// The document uses the hardware's project schema namespace, so the
/// package's files agree on one schema version.
///
/// TODO: Copy the product text translations from `Hardware.xml/Languages`
/// as `CatalogItem/@Name` translations. Without them ETS shows the
/// default-language name in every UI language.
pub fn synthesize_catalogue_xml(hardware_xml: &str, section_name: &str) -> Result<String, SigningError> {
    let hardware_xml = hardware_xml.trim_start_matches('\u{feff}');
    let mut reader = Reader::from_str(hardware_xml);
    reader.config_mut().trim_text(true);

    let mut namespace = None;
    let mut manufacturer = None;
    // Products and relations of the `Hardware` element being read. They are
    // paired when it closes, as either list may come first.
    let mut products: Vec<HashMap<String, String>> = Vec::new();
    let mut relations: Vec<String> = Vec::new();
    let mut items = Vec::new();

    loop {
        match reader.read_event()? {
            Event::Start(element) | Event::Empty(element) => match element.local_name().as_ref() {
                b"KNX" => namespace = extract_attrs(&element).remove("xmlns"),
                b"Manufacturer" => manufacturer = extract_attrs(&element).remove("RefId"),
                b"Product" => products.push(extract_attrs(&element)),
                b"Hardware2Program" => {
                    let id = extract_attrs(&element)
                        .remove("Id")
                        .ok_or_else(|| SigningError::MissingElement("Hardware2Program/@Id".to_owned()))?;
                    relations.push(id);
                }
                _ => {}
            },
            // `Hardware` names both the container and each element in it; a
            // container closes with no products left, so it adds nothing.
            Event::End(element) if element.local_name().as_ref() == b"Hardware" => {
                for relation in &relations {
                    for product in &products {
                        items.push(catalogue_item(product, relation)?);
                    }
                }
                products.clear();
                relations.clear();
            }
            Event::Eof => break,
            _ => {}
        }
    }

    let manufacturer = manufacturer.ok_or_else(|| SigningError::MissingElement("Manufacturer/@RefId".to_owned()))?;
    let namespace = namespace.ok_or_else(|| SigningError::MissingElement("KNX/@xmlns".to_owned()))?;
    let default_language =
        items.first().map(|item: &CatalogItem| item.default_language.clone()).unwrap_or_else(|| "en-US".to_owned());

    let catalogue = CatalogKnx {
        xmlns: namespace,
        manufacturer_data: CatalogManufacturerData {
            manufacturer: CatalogManufacturer {
                ref_id: manufacturer.clone(),
                catalog: Catalog {
                    catalog_sections: vec![CatalogSection {
                        id: format!("{manufacturer}_CS-1"),
                        name: section_name.to_owned(),
                        number: "1".to_owned(),
                        default_language,
                        catalog_items: items,
                        subsections: Vec::new(),
                    }],
                },
            },
        },
        ..CatalogKnx::default()
    };
    crate::xml::to_string(&catalogue).map_err(|error| match error {
        crate::xml::XmlError::Serialize(source) => SigningError::CatalogueSerialize(source),
        crate::xml::XmlError::Deserialize(_) => unreachable!("serialization cannot return a parse error"),
    })
}

/// One catalogue entry for `product` with the program relation `relation`.
///
/// The ID follows the MT convention, `<relation>_CI-<product suffix>-<n>`,
/// so it stays unique when several relations offer the same product.
fn catalogue_item(product: &HashMap<String, String>, relation: &str) -> Result<CatalogItem, SigningError> {
    let id = product.get("Id").ok_or_else(|| SigningError::MissingElement("Product/@Id".to_owned()))?;
    let suffix = id.rsplit_once("_P-").map_or(id.as_str(), |(_, suffix)| suffix);
    Ok(CatalogItem {
        id: format!("{relation}_CI-{suffix}-1"),
        name: product.get("Text").cloned().unwrap_or_else(|| id.clone()),
        number: "1".to_owned(),
        product_ref_id: id.clone(),
        hardware2program_ref_id: relation.to_owned(),
        // The schema leaves it optional; fall back to the generator's default.
        default_language: product.get("DefaultLanguage").cloned().unwrap_or_else(|| "en-US".to_owned()),
    })
}

// ================================================================================
// Repackaging
// ================================================================================

/// Re-sign existing manufacturer content as a `.knxprod` with the converter
/// key.
///
/// Application programs are written unchanged and must each declare their
/// `Hash`. `Hardware.xml` must already carry correct `Product` and
/// `Hardware2Program` hashes: this crate's model of the registration-relevant
/// attributes is checked against them before anything is signed, so a schema
/// attribute the model does not know yields an error rather than a package
/// ETS rejects. The hashes are then written again and every `RegistrationInfo`
/// is replaced by a converter-signed `Registered` one.
///
/// `config.catalog` is written as given; use [`synthesize_catalogue_xml`] when
/// the source has none.
pub fn repackage_knxprod(
    config: &SigningConfig,
    master_data: MasterDataSource,
    key: &ConverterKey,
) -> Result<Vec<u8>, SigningError> {
    // The declared program hashes are both the H2P chain input and the
    // reference the hardware hashes are checked with.
    let mut application_hashes = HashMap::new();
    for (program_id, program_xml) in &config.application_programs {
        let hashes = extract_app_program_hashes(program_xml.trim_start_matches('\u{feff}'))?;
        let hash = hashes
            .get(program_id)
            .ok_or_else(|| SigningError::MissingElement(format!("ApplicationProgram {program_id:?} Hash")))?;
        application_hashes.insert(program_id.clone(), hash.clone());
    }

    let hardware_xml = config.hardware.trim_start_matches('\u{feff}');
    let verification = verify_hardware_xml(hardware_xml, &application_hashes)?;
    let mut mismatches = Vec::new();
    for product in verification.products.iter().filter(|product| !product.valid) {
        mismatches
            .push(format!("Product {:?} declares {:?}, computed {:?}", product.id, product.expected, product.computed));
    }
    for relation in &verification.hardware2programs {
        if relation.app_hashes_found != relation.app_refs.len() {
            mismatches.push(format!(
                "Hardware2Program {:?} references {:?}, but the package carries only {} of them",
                relation.id, relation.app_refs, relation.app_hashes_found
            ));
        } else if !relation.valid {
            mismatches.push(format!(
                "Hardware2Program {:?} declares {:?}, computed {:?}",
                relation.id, relation.expected, relation.computed
            ));
        }
    }
    if !mismatches.is_empty() {
        return Err(SigningError::VerificationFailed(mismatches.join("; ")));
    }

    let applications = SignedApplications::Preserved(&application_hashes);
    write_knxprod(config, applications, master_data, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{PackageStore, RawArchive};
    use crate::signing::packaging::packager::tests::{
        PROGRAM_HASH, PROGRAM_ID, ROOT, converter_key, exported_hardware,
    };

    /// A program declaring the vendor-style hash of the shared fixture.
    fn application_program() -> String {
        format!(
            "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?>\n{ROOT}<ManufacturerData><Manufacturer RefId=\"M-0083\"><ApplicationPrograms><ApplicationProgram Id=\"{PROGRAM_ID}\" ApplicationNumber=\"1111\" ApplicationVersion=\"16\" ProgramType=\"ApplicationProgram\" MaskVersion=\"MV-07B0\" Name=\"Bus Power Supply\" LoadProcedureStyle=\"MergedProcedure\" PeiType=\"0\" DefaultLanguage=\"en-US\" DynamicTableManagement=\"false\" Linkable=\"false\" Hash=\"{PROGRAM_HASH}\"><Static><Code/></Static></ApplicationProgram></ApplicationPrograms></Manufacturer></ManufacturerData></KNX>"
        )
    }

    fn exported_config() -> SigningConfig {
        let hardware = exported_hardware();
        SigningConfig {
            manufacturer_id: "0083".to_owned(),
            application_programs: vec![(PROGRAM_ID.to_owned(), application_program())],
            catalog: synthesize_catalogue_xml(&hardware, "Repackaged products").expect("catalogue synthesizes"),
            hardware,
            baggage_files: Vec::new(),
        }
    }

    #[test]
    fn catalogue_offers_each_product_with_its_relations() {
        let catalogue = synthesize_catalogue_xml(&exported_hardware(), "Repackaged products").expect("synthesizes");
        let catalogue: CatalogKnx = crate::xml::from_str(&catalogue).expect("catalogue parses");
        assert_eq!(catalogue.xmlns, "http://knx.org/xml/project/20", "the hardware's schema is kept");

        let section = &catalogue.manufacturer_data.manufacturer.catalog.catalog_sections[0];
        assert_eq!(section.name, "Repackaged products");
        // The hardware without a relation offers nothing.
        let items = section.catalog_items.iter().map(|item| item.id.as_str()).collect::<Vec<_>>();
        assert_eq!(items, ["M-0083_H-488-1_HP-0457-10-06BC_CI-STC.2D1280.2E01-1"]);
        assert_eq!(section.catalog_items[0].name, "L&J supply");
    }

    #[test]
    fn repackaging_keeps_programs_and_signs_every_registration() {
        let config = exported_config();
        let master =
            "<KNX xmlns=\"http://knx.org/xml/project/20\"><MasterData Id=\"MD-1\" Version=\"1\"/></KNX>".to_owned();
        let bytes =
            repackage_knxprod(&config, MasterDataSource::Content(master), &converter_key()).expect("repackages");

        let archive = RawArchive::from_bytes(&bytes).expect("package opens");
        let program = archive.entry(&format!("M-0083/{PROGRAM_ID}.xml")).expect("program is packaged");
        assert_eq!(program.bytes(), config.application_programs[0].1.as_bytes(), "the program is unchanged");
        let hardware = std::str::from_utf8(archive.entry("M-0083/Hardware.xml").expect("hardware").bytes())
            .expect("hardware is UTF-8");
        assert_eq!(hardware.matches("RegistrationStatus=\"Registered\"").count(), 3);

        // The importer verifies every hash chain and directory signature.
        let store = tempfile::tempdir().expect("scratch store");
        let imported = PackageStore::new(store.path()).import_bytes(&bytes).expect("package imports");
        assert_eq!(imported.notices, []);
        assert_eq!(imported.catalog_item_count(), 1);
    }

    #[test]
    fn repackaging_rejects_a_hash_it_does_not_reproduce() {
        // An attribute changed after hashing stands in for one the hash model
        // does not know: either way the declared hash is not reproduced.
        let mut config = exported_config();
        config.hardware = config.hardware.replace("STC-1280.01\"", "STC-1280.99\"");
        let master = "<KNX/>".to_owned();
        let error = repackage_knxprod(&config, MasterDataSource::Content(master), &converter_key())
            .expect_err("a stale Product hash is refused");
        assert!(
            matches!(&error, SigningError::VerificationFailed(message) if message.contains("M-0083_H-488-1_P-STC.2D1280.2E01")),
            "{error:?}"
        );
    }
}
