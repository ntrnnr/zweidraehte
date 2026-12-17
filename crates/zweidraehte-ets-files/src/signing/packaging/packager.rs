//! ZIP packaging and directory signing for .knxprod files.

use std::collections::HashMap;
use std::io::{Cursor, Seek, Write};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

use super::{ConverterKey, SigningConfig};
use crate::master_data::{MasterDataSource, get_master_data};
use crate::signing::SigningError;

type DirectoryFiles = Vec<(String, Vec<u8>)>;
type SignedDirectory = (DirectoryFiles, String);

/// Sign Hardware.xml in-place (updates Hash and RegistrationInfo).
///
/// Returns the modified XML content with:
/// - Hash attributes added to Product and Hardware2Program elements
/// - RegistrationInfo child elements added with registration signatures
pub fn sign_hardware_xml(
    hardware_xml: &str,
    app_program_hashes: &HashMap<String, String>,
    key: &ConverterKey,
) -> Result<String, SigningError> {
    use super::hashes::{compute_hardware2program_hash_bytes_for_schema, compute_product_hash_bytes_for_schema};
    use super::signatures::create_registration_signature;

    // Packages may start with a UTF-8 byte order mark, which the reader
    // would reject in front of the declaration. Keep it on the output.
    let byte_order_mark = hardware_xml.starts_with('\u{feff}');
    let hardware_xml = hardware_xml.trim_start_matches('\u{feff}');
    let mut reader = Reader::from_str(hardware_xml);
    reader.config_mut().trim_text(false); // Preserve whitespace

    let mut writer = Writer::new(Cursor::new(Vec::new()));

    // Track current context
    let mut schema_version = None;
    let mut current_hardware_attrs: Option<HashMap<String, String>> = None;
    let mut in_products = false;
    let mut in_hardware2programs = false;
    let mut current_h2p_attrs: Option<HashMap<String, String>> = None;
    let mut current_h2p_start: Option<BytesStart<'static>> = None;
    let mut current_app_refs: Vec<String> = Vec::new();
    let mut pending_product_registration: Option<(String, String)> = None; // (hash, signature)
    let mut in_h2p_element = false;
    // The layout inside the Hardware2Program being rebuilt: the whitespace
    // in front of its first child, which every rebuilt child gets, and the
    // whitespace seen since the last child, which ends up in front of the
    // closing tag. A one-line source has neither and stays one line.
    let mut h2p_child_indent: Option<String> = None;
    let mut h2p_trailing_text: Option<String> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local_name_bytes = e.local_name();
                let name = std::str::from_utf8(local_name_bytes.as_ref()).unwrap_or("");

                match name {
                    // Which attributes are registration-relevant depends on the
                    // project schema, as in `verify_hardware_xml`, so a hash
                    // written here is the one an importer recomputes.
                    "KNX" => {
                        schema_version = extract_attrs_from_event(&e)
                            .get("xmlns")
                            .and_then(|namespace| crate::schema::schema_version_from_namespace(namespace));
                        writer.write_event(Event::Start(e))?;
                    }
                    "Hardware" => {
                        let attrs = extract_attrs_from_event(&e);
                        let id = attrs.get("Id").cloned().unwrap_or_default();
                        // Only track actual Hardware elements, not Hardware2Program
                        if !id.contains("_HP-") && id.contains("_H-") {
                            current_hardware_attrs = Some(attrs);
                        }
                        writer.write_event(Event::Start(e))?;
                    }
                    "Products" => {
                        in_products = true;
                        writer.write_event(Event::Start(e))?;
                    }
                    "Hardware2Programs" => {
                        in_hardware2programs = true;
                        writer.write_event(Event::Start(e))?;
                    }
                    "Product" if in_products => {
                        let attrs = extract_attrs_from_event(&e);

                        // Compute hash if we have hardware context
                        if let Some(ref hw_attrs) = current_hardware_attrs {
                            let hash_bytes = compute_product_hash_bytes_for_schema(hw_attrs, &attrs, schema_version);
                            let hash = BASE64.encode(&hash_bytes);
                            let signature = create_registration_signature(&hash_bytes, "Registered", None, key)?;

                            // Replace any declared Hash so re-signing an already
                            // signed document cannot emit a duplicate attribute.
                            let mut new_elem = BytesStart::new("Product");
                            push_attributes_except_hash(&mut new_elem, &e);
                            new_elem.push_attribute(("Hash", hash.as_str()));

                            writer.write_event(Event::Start(new_elem))?;
                            pending_product_registration = Some((hash, signature));
                        } else {
                            writer.write_event(Event::Start(e))?;
                        }
                    }
                    "Hardware2Program" if in_hardware2programs => {
                        let attrs = extract_attrs_from_event(&e);
                        current_h2p_attrs = Some(attrs);
                        // Keep the element itself so the rewritten start tag keeps
                        // the source attribute order; a map would shuffle it.
                        current_h2p_start = Some(e.to_owned());
                        current_app_refs.clear();
                        h2p_child_indent = None;
                        h2p_trailing_text = None;
                        in_h2p_element = true;
                        // Don't write the element yet - we'll write it at the end with Hash added
                    }
                    _ => {
                        if !in_h2p_element {
                            writer.write_event(Event::Start(e))?;
                        }
                        // Skip writing anything while inside H2P - we'll reconstruct it at the end
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                let local_name_bytes = e.local_name();
                let name = std::str::from_utf8(local_name_bytes.as_ref()).unwrap_or("");

                match name {
                    "Product" if in_products => {
                        let attrs = extract_attrs_from_event(&e);

                        // Compute hash if we have hardware context
                        if let Some(ref hw_attrs) = current_hardware_attrs {
                            let hash_bytes = compute_product_hash_bytes_for_schema(hw_attrs, &attrs, schema_version);
                            let hash = BASE64.encode(&hash_bytes);
                            let signature = create_registration_signature(&hash_bytes, "Registered", None, key)?;

                            // Convert empty element to start+content+end so we can add
                            // RegistrationInfo. A declared Hash is replaced, as above.
                            let mut new_elem = BytesStart::new("Product");
                            push_attributes_except_hash(&mut new_elem, &e);
                            new_elem.push_attribute(("Hash", hash.as_str()));

                            writer.write_event(Event::Start(new_elem))?;

                            // Add RegistrationInfo
                            let mut reg_elem = BytesStart::new("RegistrationInfo");
                            reg_elem.push_attribute(("RegistrationStatus", "Registered"));
                            reg_elem.push_attribute(("RegistrationSignature", signature.as_str()));
                            writer.write_event(Event::Empty(reg_elem))?;

                            writer.write_event(Event::End(BytesEnd::new("Product")))?;
                        } else {
                            writer.write_event(Event::Empty(e))?;
                        }
                    }
                    "ApplicationProgramRef" if in_h2p_element => {
                        // Collect ApplicationProgramRef - we reconstruct these when writing H2P
                        if h2p_child_indent.is_none() {
                            h2p_child_indent = h2p_trailing_text.take();
                        }
                        h2p_trailing_text = None;
                        let attrs = extract_attrs_from_event(&e);
                        if let Some(ref_id) = attrs.get("RefId") {
                            current_app_refs.push(ref_id.clone());
                        }
                        // Don't write - we'll reconstruct at the end of Hardware2Program
                    }
                    "RegistrationInfo" if in_h2p_element => {
                        // Skip existing RegistrationInfo inside H2P - we'll add our own
                        if h2p_child_indent.is_none() {
                            h2p_child_indent = h2p_trailing_text.take();
                        }
                        h2p_trailing_text = None;
                    }
                    "RegistrationInfo" => {
                        // Skip existing RegistrationInfo elements outside H2P too
                    }
                    _ => {
                        if !in_h2p_element {
                            writer.write_event(Event::Empty(e))?;
                        }
                        // Skip any other empty elements inside H2P - they shouldn't exist normally
                    }
                }
            }
            Ok(Event::End(e)) => {
                let local_name_bytes = e.local_name();
                let name = std::str::from_utf8(local_name_bytes.as_ref()).unwrap_or("");

                match name {
                    "Hardware" => {
                        current_hardware_attrs = None;
                        writer.write_event(Event::End(e))?;
                    }
                    "Products" => {
                        in_products = false;
                        writer.write_event(Event::End(e))?;
                    }
                    "Hardware2Programs" => {
                        in_hardware2programs = false;
                        writer.write_event(Event::End(e))?;
                    }
                    "Product" if in_products => {
                        // Add RegistrationInfo before closing the element
                        if let Some((_, signature)) = pending_product_registration.take() {
                            let mut reg_elem = BytesStart::new("RegistrationInfo");
                            reg_elem.push_attribute(("RegistrationStatus", "Registered"));
                            reg_elem.push_attribute(("RegistrationSignature", signature.as_str()));
                            writer.write_event(Event::Empty(reg_elem))?;
                        }
                        writer.write_event(Event::End(e))?;
                    }
                    "Hardware2Program" if in_hardware2programs => {
                        // Now we have all ApplicationProgramRefs, compute hash and write element with Hash
                        if let (Some(hw_attrs), Some(h2p_attrs)) = (&current_hardware_attrs, &current_h2p_attrs) {
                            let h2p_app_hashes: Vec<String> =
                                current_app_refs.iter().filter_map(|r| app_program_hashes.get(r).cloned()).collect();

                            let hash_bytes = compute_hardware2program_hash_bytes_for_schema(
                                hw_attrs,
                                h2p_attrs,
                                &current_app_refs,
                                if h2p_app_hashes.is_empty() { None } else { Some(&h2p_app_hashes) },
                                schema_version,
                            );
                            let hash = BASE64.encode(&hash_bytes);

                            let signature = create_registration_signature(&hash_bytes, "Registered", None, key)?;

                            // Write the Hardware2Program start tag with its original
                            // attributes, in source order, and a fresh Hash.
                            let mut new_elem = BytesStart::new("Hardware2Program");
                            if let Some(start) = &current_h2p_start {
                                push_attributes_except_hash(&mut new_elem, start);
                            }
                            new_elem.push_attribute(("Hash", hash.as_str()));
                            writer.write_event(Event::Start(new_elem))?;

                            // Each rebuilt child takes the source's child
                            // indentation, and the closing tag its own.
                            let indent = h2p_child_indent.as_deref().unwrap_or("");

                            // Write ApplicationProgramRef elements
                            for ref_id in &current_app_refs {
                                writer.write_event(Event::Text(BytesText::from_escaped(indent)))?;
                                let mut ref_elem = BytesStart::new("ApplicationProgramRef");
                                ref_elem.push_attribute(("RefId", ref_id.as_str()));
                                writer.write_event(Event::Empty(ref_elem))?;
                            }

                            // Add RegistrationInfo before closing
                            writer.write_event(Event::Text(BytesText::from_escaped(indent)))?;
                            let mut reg_elem = BytesStart::new("RegistrationInfo");
                            reg_elem.push_attribute(("RegistrationStatus", "Registered"));
                            reg_elem.push_attribute(("RegistrationSignature", signature.as_str()));
                            writer.write_event(Event::Empty(reg_elem))?;
                            let closing = h2p_trailing_text.as_deref().unwrap_or("");
                            writer.write_event(Event::Text(BytesText::from_escaped(closing)))?;
                        }

                        in_h2p_element = false;
                        current_h2p_attrs = None;
                        current_h2p_start = None;
                        current_app_refs.clear();
                        writer.write_event(Event::End(e))?;
                    }
                    _ => {
                        if !in_h2p_element {
                            writer.write_event(Event::End(e))?;
                        }
                        // Skip end tags inside H2P - we reconstruct the whole element
                    }
                }
            }
            Ok(Event::Text(e)) => {
                if !in_h2p_element {
                    writer.write_event(Event::Text(e))?;
                } else if e.iter().all(u8::is_ascii_whitespace) {
                    // Hardware2Program holds elements only; its whitespace is
                    // layout, kept to lay out the rebuilt element the same way.
                    let text = std::str::from_utf8(&e).expect("ASCII whitespace is UTF-8");
                    h2p_trailing_text.get_or_insert_with(String::new).push_str(text);
                }
            }
            Ok(Event::Comment(e)) => {
                if !in_h2p_element {
                    writer.write_event(Event::Comment(e))?;
                }
            }
            Ok(Event::CData(e)) => {
                if !in_h2p_element {
                    writer.write_event(Event::CData(e))?;
                }
            }
            Ok(Event::Decl(e)) => {
                writer.write_event(Event::Decl(e))?;
            }
            Ok(Event::PI(e)) => {
                writer.write_event(Event::PI(e))?;
            }
            Ok(Event::DocType(e)) => {
                writer.write_event(Event::DocType(e))?;
            }
            Ok(Event::Eof) => break,
            Err(error) => return Err(SigningError::XmlRead(error)),
        }
    }

    let result = String::from_utf8(writer.into_inner().into_inner()).map_err(SigningError::Utf8)?;
    Ok(if byte_order_mark { format!("\u{feff}{result}") } else { result })
}

/// Copy every attribute of `source` except `Hash` onto `target`.
///
/// Signing derives `Hash` itself; keeping a declared one would produce a
/// duplicate attribute, which no XML parser (ETS included) accepts. The
/// attribute is moved over still escaped: pushing its raw text as a `&str`
/// would escape it a second time (`&amp;` becoming `&amp;amp;`).
fn push_attributes_except_hash(target: &mut BytesStart<'_>, source: &BytesStart<'_>) {
    for attr in source.attributes().flatten() {
        if attr.key.as_ref() != b"Hash" {
            target.push_attribute(attr);
        }
    }
}

/// Extract attributes from an XML event, unescaped.
///
/// Registration hashes cover the unescaped value, so `L&amp;J` is hashed
/// as `L&J`.
fn extract_attrs_from_event(e: &BytesStart) -> HashMap<String, String> {
    super::signatures::extract_attrs(e)
}

/// Sign ApplicationProgram XML by adding Hash attribute.
///
/// Returns the modified XML content with Hash attribute added to the ApplicationProgram element.
pub fn sign_application_program_xml(app_xml: &str) -> Result<String, SigningError> {
    use super::hashes::compute_application_program_hash;

    let mut reader = Reader::from_str(app_xml);
    reader.config_mut().trim_text(false);

    let mut writer = Writer::new(Cursor::new(Vec::new()));

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local_name_bytes = e.local_name();
                let name = std::str::from_utf8(local_name_bytes.as_ref()).unwrap_or("");

                if name == "ApplicationProgram" {
                    let attrs = extract_attrs_from_event(&e);

                    // Compute hash from attributes
                    let hash = compute_application_program_hash(&attrs);

                    // Write element with Hash attribute added
                    let mut new_elem = BytesStart::new("ApplicationProgram");
                    push_attributes_except_hash(&mut new_elem, &e);
                    new_elem.push_attribute(("Hash", hash.as_str()));
                    writer.write_event(Event::Start(new_elem))?;
                } else {
                    writer.write_event(Event::Start(e))?;
                }
            }
            Ok(Event::Empty(e)) => {
                let local_name_bytes = e.local_name();
                let name = std::str::from_utf8(local_name_bytes.as_ref()).unwrap_or("");

                if name == "ApplicationProgram" {
                    let attrs = extract_attrs_from_event(&e);

                    // Compute hash from attributes
                    let hash = compute_application_program_hash(&attrs);

                    // Write element with Hash attribute added
                    let mut new_elem = BytesStart::new("ApplicationProgram");
                    push_attributes_except_hash(&mut new_elem, &e);
                    new_elem.push_attribute(("Hash", hash.as_str()));
                    writer.write_event(Event::Empty(new_elem))?;
                } else {
                    writer.write_event(Event::Empty(e))?;
                }
            }
            Ok(Event::End(e)) => {
                writer.write_event(Event::End(e))?;
            }
            Ok(Event::Text(e)) => {
                writer.write_event(Event::Text(e))?;
            }
            Ok(Event::Comment(e)) => {
                writer.write_event(Event::Comment(e))?;
            }
            Ok(Event::CData(e)) => {
                writer.write_event(Event::CData(e))?;
            }
            Ok(Event::Decl(e)) => {
                writer.write_event(Event::Decl(e))?;
            }
            Ok(Event::PI(e)) => {
                writer.write_event(Event::PI(e))?;
            }
            Ok(Event::DocType(e)) => {
                writer.write_event(Event::DocType(e))?;
            }
            Ok(Event::Eof) => break,
            Err(error) => return Err(SigningError::XmlRead(error)),
        }
    }

    let result = writer.into_inner().into_inner();
    String::from_utf8(result).map_err(SigningError::Utf8)
}

/// Configuration for a project to embed in a `.knxproj` archive.
pub struct ProjectConfig {
    /// Project ID (e.g., "P-0001").
    pub project_id: String,
    /// Content of `project.xml` (metadata: name, GUID, Puid counter).
    pub project_xml: String,
    /// Content of `0.xml` (topology with device instances).
    pub topology_xml: String,
}

/// How the application programs of a package get their `Hash`.
pub(super) enum SignedApplications<'a> {
    /// Derive each hash from the program's attributes and write it into the
    /// program. Used for content this crate generated.
    Derived,
    /// Keep every program byte for byte; these are the hashes they declare.
    Preserved(&'a HashMap<String, String>),
}

/// Sign all manufacturer files and return the signed directory contents
/// together with the directory signature.
///
/// When `include_catalog` is false, `Catalog.xml` is omitted from the
/// directory — this matches the ETS convention for `.knxproj` archives
/// which embed a project instead.
fn sign_manufacturer_files(
    config: &SigningConfig,
    applications: &SignedApplications<'_>,
    include_catalog: bool,
    key: &ConverterKey,
) -> Result<SignedDirectory, SigningError> {
    use super::signatures::sign_directory_contents;

    // Collect every application program hash for Hardware.xml signing,
    // signing the programs first where the hash is ours to derive.
    let mut all_app_hashes: HashMap<String, String> = HashMap::new();
    let mut signed_app_programs: Vec<(String, Vec<u8>)> = Vec::new();

    for (program_id, program_xml) in &config.application_programs {
        let program_bytes = match applications {
            SignedApplications::Derived => {
                let signed_xml = sign_application_program_xml(program_xml)?;
                all_app_hashes.extend(extract_app_program_hashes(&signed_xml)?);
                signed_xml.into_bytes()
            }
            SignedApplications::Preserved(_) => program_xml.as_bytes().to_vec(),
        };
        signed_app_programs.push((format!("{}.xml", program_id), program_bytes));
    }
    if let SignedApplications::Preserved(hashes) = applications {
        all_app_hashes.extend(hashes.iter().map(|(id, hash)| (id.clone(), hash.clone())));
    }

    // Sign Hardware.xml using the collected hashes from all app programs.
    let signed_hardware = sign_hardware_xml(&config.hardware, &all_app_hashes, key)?;

    // Collect files for the manufacturer directory.
    let mut dir_files: Vec<(String, Vec<u8>)> = Vec::new();
    dir_files.extend(signed_app_programs);
    dir_files.push(("Hardware.xml".to_string(), signed_hardware.into_bytes()));
    if include_catalog {
        dir_files.push(("Catalog.xml".to_string(), config.catalog.as_bytes().to_vec()));
    }

    // Add baggage files.
    for (path, content) in &config.baggage_files {
        dir_files.push((path.clone(), content.clone()));
    }

    // Create directory signature.
    let files_refs: Vec<(String, &[u8])> = dir_files.iter().map(|(p, c)| (p.clone(), c.as_slice())).collect();
    let dir_signature = sign_directory_contents(&files_refs, key)?;

    Ok((dir_files, dir_signature))
}

/// Write a signed directory into a ZIP: the directory's files under
/// `{dir_name}/` and a `{dir_name}.signature` file with UTF-8 BOM.
fn write_signed_directory<W: Write + Seek>(
    zip: &mut ZipWriter<W>,
    dir_name: &str,
    files: &[(String, Vec<u8>)],
    signature: &str,
    options: SimpleFileOptions,
) -> Result<(), SigningError> {
    for (filename, content) in files {
        let path = format!("{}/{}", dir_name, filename);
        zip.start_file(&path, options)?;
        zip.write_all(content)?;
    }

    let sig_filename = format!("{}.signature", dir_name);
    zip.start_file(&sig_filename, options)?;
    // UTF-8 BOM, matching the ETS convention.
    zip.write_all(&[0xEF, 0xBB, 0xBF])?;
    zip.write_all(signature.as_bytes())?;

    Ok(())
}

/// Create a signed `.knxprod` ZIP archive.
pub fn create_knxprod(
    config: &SigningConfig,
    master_data: MasterDataSource,
    key: &ConverterKey,
) -> Result<Vec<u8>, SigningError> {
    write_knxprod(config, SignedApplications::Derived, master_data, key)
}

/// Sign the manufacturer directory and write it as a `.knxprod` ZIP.
pub(super) fn write_knxprod(
    config: &SigningConfig,
    applications: SignedApplications<'_>,
    master_data: MasterDataSource,
    key: &ConverterKey,
) -> Result<Vec<u8>, SigningError> {
    let manuf_dir = format!("M-{}", config.manufacturer_id);
    let master_xml = get_master_data(&master_data)?;
    let (dir_files, dir_signature) = sign_manufacturer_files(config, &applications, true, key)?;

    let mut zip_buffer = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut zip_buffer);
        let file_options = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(6));

        zip.start_file("knx_master.xml", file_options)?;
        zip.write_all(master_xml.as_bytes())?;

        write_signed_directory(&mut zip, &manuf_dir, &dir_files, &dir_signature, file_options)?;

        zip.finish()?;
    }

    Ok(zip_buffer.into_inner())
}

/// Create a signed `.knxproj` ZIP archive.
///
/// A `.knxproj` is a superset of `.knxprod`: it contains the same signed
/// manufacturer directory and master data, plus a project directory
/// (`P-XXXX/`) with `project.xml` and `0.xml`, signed with its own
/// directory signature.
pub fn create_knxproj(
    config: &SigningConfig,
    project: &ProjectConfig,
    master_data: MasterDataSource,
    key: &ConverterKey,
) -> Result<Vec<u8>, SigningError> {
    create_knxproj_multi(std::slice::from_ref(config), project, master_data, key)
}

/// Create a signed `.knxproj` containing any number of manufacturer
/// directories. Each directory is signed independently, matching ETS's
/// archive layout.
pub fn create_knxproj_multi(
    configs: &[SigningConfig],
    project: &ProjectConfig,
    master_data: MasterDataSource,
    key: &ConverterKey,
) -> Result<Vec<u8>, SigningError> {
    use super::signatures::sign_directory_contents;

    let mut directories = std::collections::BTreeSet::new();
    let mut manufacturers = Vec::with_capacity(configs.len());
    for config in configs {
        let directory = format!("M-{}", config.manufacturer_id.strip_prefix("M-").unwrap_or(&config.manufacturer_id));
        if !directories.insert(directory.clone()) {
            return Err(SigningError::DuplicateManufacturer(directory));
        }
        let (files, signature) = sign_manufacturer_files(config, &SignedApplications::Derived, false, key)?;
        manufacturers.push((directory, files, signature));
    }

    let master_xml = get_master_data(&master_data)?;

    // Sign the project directory.
    let project_files: Vec<(String, Vec<u8>)> = vec![
        ("project.xml".to_string(), project.project_xml.as_bytes().to_vec()),
        ("0.xml".to_string(), project.topology_xml.as_bytes().to_vec()),
    ];
    let project_refs: Vec<(String, &[u8])> = project_files.iter().map(|(p, c)| (p.clone(), c.as_slice())).collect();
    let project_signature = sign_directory_contents(&project_refs, key)?;

    // Build the ZIP archive.
    let mut zip_buffer = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut zip_buffer);
        let file_options = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(6));

        zip.start_file("knx_master.xml", file_options)?;
        zip.write_all(master_xml.as_bytes())?;

        for (directory, files, signature) in &manufacturers {
            write_signed_directory(&mut zip, directory, files, signature, file_options)?;
        }
        write_signed_directory(&mut zip, &project.project_id, &project_files, &project_signature, file_options)?;

        zip.finish()?;
    }

    Ok(zip_buffer.into_inner())
}

/// Extract ApplicationProgram Hash attribute from XML.
pub(super) fn extract_app_program_hashes(xml: &str) -> Result<HashMap<String, String>, SigningError> {
    let mut hashes = HashMap::new();
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                let local_name_bytes = e.local_name();
                let local_name = std::str::from_utf8(local_name_bytes.as_ref()).unwrap_or("");
                if local_name == "ApplicationProgram" {
                    let attrs = extract_attrs_from_event(&e);
                    if let (Some(id), Some(hash)) = (attrs.get("Id"), attrs.get("Hash")) {
                        hashes.insert(id.clone(), hash.clone());
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(error) => return Err(SigningError::XmlRead(error)),
            _ => {}
        }
    }

    Ok(hashes)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::schema::HardwareKnx;
    use crate::signing::verify_hardware_xml;

    pub(in super::super) const ROOT: &str = r#"<KNX xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" CreatedBy="MT" ToolVersion="6.4.8850.0" xmlns="http://knx.org/xml/project/20">"#;
    pub(in super::super) const PROGRAM_ID: &str = "M-0083_A-0457-10-06BC";
    /// A vendor-style 16-octet program hash, which this crate would never
    /// derive itself.
    pub(in super::super) const PROGRAM_HASH: &str = "BuvzeOyM3i7kwuo+JEYNvA==";

    pub(in super::super) fn converter_key() -> ConverterKey {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join("converter_key.xml");
        ConverterKey::from_file(path).expect("converter key loads")
    }

    pub(in super::super) fn program_hashes() -> HashMap<String, String> {
        HashMap::from([(PROGRAM_ID.to_owned(), PROGRAM_HASH.to_owned())])
    }

    /// Hardware as a project export leaves it: one hardware with its program
    /// relation, one whose relation the export dropped, no registration.
    /// The product text needs escaping, which signing must not double.
    pub(in super::super) fn exported_hardware() -> String {
        let unsigned = format!(
            "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?>\n{ROOT}<ManufacturerData><Manufacturer RefId=\"M-0083\"><Hardware>\
             <Hardware Id=\"M-0083_H-488-1\" Name=\"Supply\" SerialNumber=\"488\" VersionNumber=\"1\" BusCurrent=\"1280\" HasIndividualAddress=\"true\" HasApplicationProgram=\"true\" IsPowerSupply=\"true\">\
             <Products><Product Id=\"M-0083_H-488-1_P-STC.2D1280.2E01\" Text=\"L&amp;J supply\" OrderNumber=\"STC-1280.01\" IsRailMounted=\"true\" DefaultLanguage=\"en-US\" /></Products>\
             <Hardware2Programs><Hardware2Program Id=\"M-0083_H-488-1_HP-0457-10-06BC\" MediumTypes=\"MT-0\"><ApplicationProgramRef RefId=\"{PROGRAM_ID}\" /></Hardware2Program></Hardware2Programs>\
             </Hardware>\
             <Hardware Id=\"M-0083_H-486-1\" Name=\"Unused\" SerialNumber=\"486\" VersionNumber=\"1\" HasIndividualAddress=\"true\" HasApplicationProgram=\"true\">\
             <Products><Product Id=\"M-0083_H-486-1_P-STC.2D0640.2E02S\" Text=\"Unused supply\" OrderNumber=\"STC-0640.02S\" IsRailMounted=\"true\" DefaultLanguage=\"en-US\" /></Products>\
             </Hardware>\
             </Hardware></Manufacturer></ManufacturerData></KNX>"
        );
        let signed = sign_hardware_xml(&unsigned, &program_hashes(), &converter_key()).expect("hardware signs");

        // The export keeps the hashes but strips every registration.
        let mut exported = signed.clone();
        while let Some(start) = exported.find("<RegistrationInfo ") {
            let end = start + exported[start..].find("/>").expect("registration is an empty element") + 2;
            exported.replace_range(start..end, "");
        }
        exported
    }

    #[test]
    fn hardware_without_program_relations_parses() {
        let hardware = exported_hardware();
        let hardware: HardwareKnx =
            crate::xml::from_str(hardware.trim_start_matches('\u{feff}')).expect("hardware parses");
        assert!(hardware.manufacturer_data.manufacturer.hardware.hardware[1].hardware2programs.is_empty());
    }

    #[test]
    fn re_signing_replaces_hashes_and_keeps_escapes() {
        let exported = exported_hardware();
        let once = sign_hardware_xml(&exported, &program_hashes(), &converter_key()).expect("hardware signs");
        let twice = sign_hardware_xml(&once, &program_hashes(), &converter_key()).expect("signed hardware signs again");

        assert!(once.starts_with('\u{feff}'), "the byte order mark survives");
        assert_eq!(once.matches(" Hash=").count(), 3, "one Hash per Product and Hardware2Program");
        assert_eq!(twice.matches(" Hash=").count(), 3);
        assert_eq!(twice.matches("<RegistrationInfo ").count(), 3, "registration is replaced, not added");
        assert!(once.contains("L&amp;J supply") && !once.contains("&amp;amp;"), "escaping is not doubled");

        let verification =
            verify_hardware_xml(twice.trim_start_matches('\u{feff}'), &program_hashes()).expect("verifies");
        assert!(verification.all_valid(), "{verification:?}");
    }

    /// The rebuilt Hardware2Program keeps the source's layout: each child
    /// on its own line at the child indentation, the closing tag at its own.
    /// A one-line source stays one line.
    #[test]
    fn signing_keeps_the_layout_inside_hardware2program() {
        let one_line = exported_hardware();
        let indented = one_line
            .replace("<ApplicationProgramRef ", "\n            <ApplicationProgramRef ")
            .replace("</Hardware2Program>", "\n          </Hardware2Program>");
        assert_ne!(indented, one_line, "the fixture relation is laid out");

        let signed = sign_hardware_xml(&indented, &program_hashes(), &converter_key()).expect("hardware signs");
        let relation = &signed[signed.find("<Hardware2Program ").expect("relation is kept")..];
        let relation = &relation[..relation.find("</Hardware2Program>").expect("relation closes") + 19];
        let lines: Vec<&str> = relation.lines().collect();
        assert_eq!(lines.len(), 4, "{relation}");
        assert_eq!(lines[1], format!("            <ApplicationProgramRef RefId=\"{PROGRAM_ID}\"/>"));
        assert!(lines[2].starts_with("            <RegistrationInfo "), "{relation}");
        assert_eq!(lines[3], "          </Hardware2Program>");
        let verification =
            verify_hardware_xml(signed.trim_start_matches('\u{feff}'), &program_hashes()).expect("verifies");
        assert!(verification.all_valid(), "{verification:?}");

        let compact = sign_hardware_xml(&one_line, &program_hashes(), &converter_key()).expect("hardware signs");
        let relation = &compact[compact.find("<Hardware2Program ").expect("relation is kept")..];
        let relation = &relation[..relation.find("</Hardware2Program>").expect("relation closes")];
        assert!(!relation.contains('\n'), "{relation}");
    }

    /// Signer and verifier share their attribute reader, so a round trip
    /// cannot tell whether hashes cover escaped or unescaped values. Compare
    /// with a hash of the attributes typed out by hand instead. `Text` is not
    /// hashed, so the escaped `&` goes into the hashed `OrderNumber`.
    #[test]
    fn product_hash_covers_the_unescaped_value() {
        let hardware = exported_hardware().replace("OrderNumber=\"STC-1280.01\"", "OrderNumber=\"L&amp;J-1280\"");
        let signed = sign_hardware_xml(&hardware, &program_hashes(), &converter_key()).expect("signs");
        let product = &signed[signed.find("<Product Id=\"M-0083_H-488-1_P").expect("product is signed")..];
        let declared = product["<Product ".len()..product.find('>').expect("start tag ends")]
            .split(" Hash=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("product declares a hash");

        let attributes = |pairs: &[(&str, &str)]| -> HashMap<String, String> {
            pairs.iter().map(|&(key, value)| (key.to_owned(), value.to_owned())).collect()
        };
        let hardware = attributes(&[
            ("Id", "M-0083_H-488-1"),
            ("Name", "Supply"),
            ("SerialNumber", "488"),
            ("VersionNumber", "1"),
            ("BusCurrent", "1280"),
            ("HasIndividualAddress", "true"),
            ("HasApplicationProgram", "true"),
            ("IsPowerSupply", "true"),
        ]);
        let product = attributes(&[
            ("Id", "M-0083_H-488-1_P-STC.2D1280.2E01"),
            ("Text", "L&J supply"),
            ("OrderNumber", "L&J-1280"),
            ("IsRailMounted", "true"),
            ("DefaultLanguage", "en-US"),
        ]);
        let schema = crate::schema::schema_version_from_namespace("http://knx.org/xml/project/20");
        let expected =
            BASE64.encode(super::super::hashes::compute_product_hash_bytes_for_schema(&hardware, &product, schema));
        assert_eq!(declared, expected);
    }

    #[test]
    fn test_extract_app_program_hashes() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
        <ApplicationProgram Id="M-0083_A-009B-14-E59D" Hash="abc123==" Name="Test">
        </ApplicationProgram>"#;

        let hashes = extract_app_program_hashes(xml).expect("parse");
        assert_eq!(hashes.get("M-0083_A-009B-14-E59D"), Some(&"abc123==".to_string()));
    }
}
