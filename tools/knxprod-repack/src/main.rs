//! Repackage the products in a `.knxproj`, `.knxprod`, or extracted package
//! directory as `.knxprod` files signed with the converter key.
//!
//! The main use is a project export. ETS embeds each product a project uses,
//! but without a catalogue and without registration signatures, so the
//! embedded copy cannot be imported as a product. This tool writes one
//! `.knxprod` per manufacturer directory: application programs and
//! auxiliary files unchanged, hardware hashes checked and written again,
//! fresh converter-signed `RegistrationInfo`, a synthesized `Catalog.xml`
//! where the source has none, and a new directory signature.
//!
//! The result is a *converted* package. A vendor's certification is not
//! preserved; ETS shows the product as registered, not certified.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use zweidraehte_ets_files::archive::{KnxprodArchive, PackageStore, RawArchive};
use zweidraehte_ets_files::signing::{
    ConverterKey, MasterDataSource, SigningConfig, repackage_knxprod, synthesize_catalogue_xml, verify_hardware_xml,
};

#[derive(Parser)]
#[command(about = "Repackage products as converter-signed .knxprod files")]
struct Arguments {
    /// The converter key, as a .NET `RSAKeyValue` XML file.
    #[arg(long)]
    key: PathBuf,

    /// Directory to write the packages to.
    #[arg(long, default_value = ".")]
    out: PathBuf,

    /// Name of the catalogue section synthesized for a source without
    /// `Catalog.xml`.
    #[arg(long, default_value = "Repackaged products")]
    section_name: String,

    /// `.knxproj` or `.knxprod` files, or directories holding an extracted
    /// package (`knx_master.xml` next to `M-XXXX/`).
    #[arg(required = true)]
    inputs: Vec<PathBuf>,
}

fn main() -> Result<()> {
    let arguments = Arguments::parse();
    let key = ConverterKey::from_file(&arguments.key).context("load the converter key")?;
    std::fs::create_dir_all(&arguments.out).context("create the output directory")?;

    for input in &arguments.inputs {
        repackage_input(input, &arguments, &key).with_context(|| format!("repackage {}", input.display()))?;
    }
    Ok(())
}

// ================================================================================
// Reading the source
// ================================================================================

/// Every file of a package, by its path inside the package (`/`-separated).
type Files = BTreeMap<String, Vec<u8>>;

/// Read a ZIP package or an extracted directory into the same file map, so
/// everything after this point is independent of the source form.
fn read_files(input: &Path) -> Result<Files> {
    if input.is_dir() {
        let mut files = Files::new();
        read_directory(input, input, &mut files)?;
        return Ok(files);
    }
    let archive = RawArchive::open(input).context("open the archive")?;
    Ok(archive
        .entries()
        .iter()
        .filter(|entry| !entry.is_directory())
        .map(|entry| (entry.path().to_owned(), entry.bytes().to_vec()))
        .collect())
}

fn read_directory(root: &Path, directory: &Path, files: &mut Files) -> Result<()> {
    for entry in std::fs::read_dir(directory).with_context(|| format!("list {}", directory.display()))? {
        let entry = entry.context("read a directory entry")?;
        let path = entry.path();
        // A symlink could pull files from outside the package into a signed
        // directory, so only plain files and directories are followed.
        let file_type = entry.file_type().context("read a file type")?;
        if file_type.is_dir() {
            read_directory(root, &path, files)?;
        } else if file_type.is_file() {
            let relative = path.strip_prefix(root).expect("walked paths lie below the root");
            let relative = relative
                .components()
                .map(|component| component.as_os_str().to_str().context("decode a file name as UTF-8"))
                .collect::<Result<Vec<_>>>()?
                .join("/");
            let bytes = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
            files.insert(relative, bytes);
        } else {
            bail!("{} is neither a file nor a directory", path.display());
        }
    }
    Ok(())
}

// ================================================================================
// Lowering one manufacturer directory
// ================================================================================

/// What one manufacturer directory contributes to its package.
struct Manufacturer {
    config: SigningConfig,
    catalogue_synthesized: bool,
}

/// Split the files of `M-XXXX/` into programs, hardware, catalogue, and the
/// rest, which travels unchanged (baggage and anything unknown).
///
/// A program is a top-level `M-XXXX_A-….xml` file, the same rule the package
/// reader applies; `Baggages/` may hold XML of its own.
fn lower_manufacturer(directory: &str, files: &Files, section_name: &str) -> Result<Manufacturer> {
    let prefix = format!("{directory}/");
    let mut application_programs = Vec::new();
    let mut hardware = None;
    let mut catalogue = None;
    let mut auxiliary_files = Vec::new();

    for (path, bytes) in files.range(prefix.clone()..).take_while(|(path, _)| path.starts_with(&prefix)) {
        let relative = &path[prefix.len()..];
        let text = || String::from_utf8(bytes.clone()).with_context(|| format!("decode {path} as UTF-8"));
        match relative {
            "Hardware.xml" => hardware = Some(text()?),
            "Catalog.xml" => catalogue = Some(text()?),
            _ => match relative.strip_suffix(".xml") {
                Some(stem) if !stem.contains('/') && stem.starts_with("M-") && stem.contains("_A-") => {
                    application_programs.push((stem.to_owned(), text()?));
                }
                _ => auxiliary_files.push((relative.to_owned(), bytes.clone())),
            },
        }
    }

    let hardware = hardware.with_context(|| format!("find {directory}/Hardware.xml"))?;
    ensure!(!application_programs.is_empty(), "{directory} carries no application program");
    let catalogue_synthesized = catalogue.is_none();
    let catalogue = match catalogue {
        Some(catalogue) => catalogue,
        None => synthesize_catalogue_xml(&hardware, section_name).context("synthesize the catalogue")?,
    };

    Ok(Manufacturer {
        config: SigningConfig {
            manufacturer_id: directory.trim_start_matches("M-").to_owned(),
            application_programs,
            hardware,
            catalog: catalogue,
            baggage_files: auxiliary_files,
        },
        catalogue_synthesized,
    })
}

// ================================================================================
// Writing and checking the packages
// ================================================================================

fn repackage_input(input: &Path, arguments: &Arguments, key: &ConverterKey) -> Result<()> {
    let files = read_files(input)?;
    // Package Master Data is copied as is: it is the generation the products
    // were exported with.
    let master = files.get("knx_master.xml").context("find knx_master.xml")?;
    let master = String::from_utf8(master.clone()).context("decode knx_master.xml as UTF-8")?;

    // Manufacturer directories are the top-level `M-XXXX/` folders with
    // hardware; project folders (`P-XXXX/`) are left behind.
    let mut directories = files
        .keys()
        .filter_map(|path| path.strip_suffix("/Hardware.xml"))
        .filter(|directory| directory.starts_with("M-") && !directory.contains('/'))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    directories.dedup();
    ensure!(!directories.is_empty(), "the input has no manufacturer directory");

    let stem = input.file_stem().and_then(|stem| stem.to_str()).context("name the input")?;
    // A package is named after its input; the manufacturer is added only
    // when one input yields several packages.
    let several = directories.len() > 1;
    for directory in directories {
        let manufacturer = lower_manufacturer(&directory, &files, &arguments.section_name)
            .with_context(|| format!("read {directory}"))?;
        let bytes = repackage_knxprod(&manufacturer.config, MasterDataSource::Content(master.clone()), key)
            .with_context(|| format!("sign {directory}"))?;
        check_package(&bytes).with_context(|| format!("check the package for {directory}"))?;

        let name = if several { format!("{stem} {directory}.knxprod") } else { format!("{stem}.knxprod") };
        let path = arguments.out.join(name);
        std::fs::write(&path, &bytes).with_context(|| format!("write {}", path.display()))?;
        println!(
            "{}: {} program(s){}",
            path.display(),
            manufacturer.config.application_programs.len(),
            if manufacturer.catalogue_synthesized { ", catalogue synthesized" } else { "" }
        );
        for device in KnxprodArchive::from_bytes(&bytes).context("reopen the package")?.importable_devices()? {
            println!(
                "  {} ({}) -> {}",
                device.name,
                device.order_number.as_deref().unwrap_or("no order number"),
                device.application_program_id
            );
        }
    }
    Ok(())
}

/// Verify the written package with the project importer's own check.
///
/// The signing step checked its input already; this pass checks the output,
/// so a fault in writing the package cannot go unnoticed. The importer
/// verifies every hash chain and directory signature it finds but passes a
/// missing signature silently, so the registration signatures are counted
/// here as well.
fn check_package(bytes: &[u8]) -> Result<()> {
    // The importer works on a content-addressed store; a scratch one keeps
    // the check free of side effects.
    let store_root = std::env::temp_dir().join(format!("knxprod-repack-{}", std::process::id()));
    let imported = PackageStore::new(&store_root).import_bytes(bytes);
    std::fs::remove_dir_all(&store_root).context("remove the scratch package store")?;
    let imported = imported.context("import the package")?;
    ensure!(
        imported.notices.is_empty(),
        "the importer reports: {}",
        imported.notices.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
    );
    ensure!(imported.catalog_item_count() > 0, "the catalogue offers no device");

    let archive = RawArchive::from_bytes(bytes).context("reopen the package")?;
    for entry in archive.entries().iter().filter(|entry| entry.path().ends_with("/Hardware.xml")) {
        let hardware = std::str::from_utf8(entry.bytes()).context("decode Hardware.xml")?;
        // Without program hashes the relation hashes cannot be recomputed;
        // only the presence of each signature is needed here, as the import
        // above already verified them.
        let verification = verify_hardware_xml(hardware.trim_start_matches('\u{feff}'), &HashMap::new())
            .context("verify Hardware.xml")?;
        let signed = verification.registration_signatures.len();
        let expected = verification.products.len() + verification.hardware2programs.len();
        ensure!(signed == expected, "{}: {signed} registration signature(s), expected {expected}", entry.path());
    }
    Ok(())
}
