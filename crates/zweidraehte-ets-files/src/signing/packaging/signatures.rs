//! RSA signature creation and verification.
//!
//! Handles RSA-SHA1 signatures for:
//! - RegistrationInfo elements
//! - Directory signatures

use std::cmp::Ordering;
use std::collections::HashMap;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use rsa::traits::PublicKeyParts;
use sha1::{Digest, Sha1};

use super::attributes::{REGISTRATION_INFO_ATTRS, serialize_element};
use super::hashes::{
    MapAttributeProvider, compute_hardware2program_hash_bytes_for_schema, compute_product_hash_bytes_for_schema,
};
use super::keys::{ConverterKey, KeyType, get_converter_public_key, get_knx_cert_public_key};
use super::{
    DirectorySignatureResult, Hardware2ProgramHashResult, HardwareVerificationResult, ProductHashResult,
    RegistrationSignatureResult,
};
use crate::signing::SigningError;

/// Sign data with RSA-PKCS1v15-SHA1.
///
/// Note: We use SHA1 for compatibility with ETS, even though SHA256 would be more secure.
fn sign_sha1(data: &[u8], key: &ConverterKey) -> Result<Vec<u8>, SigningError> {
    // Hash with SHA1
    let mut hasher = Sha1::new();
    hasher.update(data);
    let hash = hasher.finalize();

    // Create the DigestInfo structure for SHA1 (PKCS#1 v1.5)
    // OID for SHA1: 1.3.14.3.2.26
    let digest_info: Vec<u8> = [
        // SEQUENCE tag + length
        0x30, 0x21, // AlgorithmIdentifier SEQUENCE
        0x30, 0x09, // OID tag + length + SHA1 OID
        0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, // NULL parameters
        0x05, 0x00, // OCTET STRING tag + length
        0x04, 0x14,
    ]
    .into_iter()
    .chain(hash.iter().copied())
    .collect();

    // Pad and sign
    let private_key = key.private_key();
    let k = private_key.size();
    let em = pkcs1v15_pad(&digest_info, k)?;

    // Raw RSA operation (None for rng since we don't need blinding for signing)
    use rsa::hazmat::rsa_decrypt_and_check;
    let signature = rsa_decrypt_and_check::<rand::rngs::OsRng>(private_key, None, &em)?;

    Ok(signature.to_bytes_be().to_vec())
}

/// PKCS#1 v1.5 padding for signature
fn pkcs1v15_pad(digest_info: &[u8], k: usize) -> Result<rsa::BigUint, SigningError> {
    let t_len = digest_info.len();
    if k < t_len + 11 {
        return Err(SigningError::Rsa(rsa::Error::MessageTooLong));
    }

    let ps_len = k - t_len - 3;
    let mut em = vec![0x00, 0x01];
    em.extend(std::iter::repeat_n(0xff, ps_len));
    em.push(0x00);
    em.extend_from_slice(digest_info);

    Ok(rsa::BigUint::from_bytes_be(&em))
}

/// Verify a signature with RSA-PKCS1v15-SHA1.
fn verify_sha1(data: &[u8], signature: &[u8], key_type: KeyType) -> Result<bool, SigningError> {
    let public_key = match key_type {
        KeyType::KnxCert => get_knx_cert_public_key()?,
        KeyType::Converter => get_converter_public_key()?,
    };

    // Hash with SHA1
    let mut hasher = Sha1::new();
    hasher.update(data);
    let hash = hasher.finalize();

    // Create DigestInfo
    let digest_info: Vec<u8> =
        [0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14]
            .into_iter()
            .chain(hash.iter().copied())
            .collect();

    // Raw RSA verification
    use rsa::hazmat::rsa_encrypt;

    let signature_int = rsa::BigUint::from_bytes_be(signature);
    let em = rsa_encrypt(&public_key, &signature_int)?;

    let em_bytes = em.to_bytes_be();
    let k = public_key.size();

    // Reconstruct expected padded message
    let expected = pkcs1v15_pad(&digest_info, k)?;
    let expected_bytes = expected.to_bytes_be();

    // Compare (constant time would be better but not critical here)
    // Pad em_bytes to k bytes if needed
    let mut em_padded = vec![0u8; k.saturating_sub(em_bytes.len())];
    em_padded.extend_from_slice(&em_bytes);

    let mut expected_padded = vec![0u8; k.saturating_sub(expected_bytes.len())];
    expected_padded.extend_from_slice(&expected_bytes);

    Ok(em_padded == expected_padded)
}

/// Create a RegistrationSignature for a RegistrationInfo element.
///
/// The signature is computed over:
/// 1. Serialized RegistrationInfo attributes
/// 2. Parent element hash bytes (Product or Hardware2Program hash)
pub fn create_registration_signature(
    parent_hash_bytes: &[u8],
    registration_status: &str,
    registration_number: Option<&str>,
    key: &ConverterKey,
) -> Result<String, SigningError> {
    let mut reg_attrs = HashMap::new();
    reg_attrs.insert("RegistrationStatus".to_string(), registration_status.to_string());
    if let Some(num) = registration_number {
        reg_attrs.insert("RegistrationNumber".to_string(), num.to_string());
    }

    let reg_provider = MapAttributeProvider::new(&reg_attrs);
    let mut message = Vec::new();
    serialize_element(&mut message, &reg_provider, REGISTRATION_INFO_ATTRS).map_err(SigningError::Io)?;
    message.extend_from_slice(parent_hash_bytes);

    let signature = sign_sha1(&message, key)?;
    Ok(BASE64.encode(&signature))
}

/// Verify a RegistrationSignature.
pub fn verify_registration_signature(
    reg_attrs: &HashMap<String, String>,
    parent_hash_bytes: &[u8],
    signature_b64: &str,
) -> Result<KeyType, SigningError> {
    let signature = BASE64.decode(signature_b64)?;

    let reg_provider = MapAttributeProvider::new(reg_attrs);
    let mut message = Vec::new();
    serialize_element(&mut message, &reg_provider, REGISTRATION_INFO_ATTRS).map_err(SigningError::Io)?;
    message.extend_from_slice(parent_hash_bytes);

    // Try KNX cert key first
    if verify_sha1(&message, &signature, KeyType::KnxCert)? {
        return Ok(KeyType::KnxCert);
    }

    // Try converter key
    if verify_sha1(&message, &signature, KeyType::Converter)? {
        return Ok(KeyType::Converter);
    }

    Err(SigningError::VerificationFailed("Signature verification failed with both keys".to_string()))
}

/// Verify a directory signature.
pub fn verify_directory_signature(
    files: &[(String, &[u8])],
    signature_b64: &str,
) -> Result<DirectorySignatureResult, SigningError> {
    let signature = match BASE64.decode(signature_b64.trim_start_matches('\u{feff}').trim()) {
        Ok(s) => s,
        Err(e) => {
            return Ok(DirectorySignatureResult {
                valid: false,
                key: None,
                files: 0,
                error: Some(format!("Invalid signature format: {}", e)),
            });
        }
    };

    let digest = build_digest_string(files);
    if verify_sha1(digest.as_bytes(), &signature, KeyType::Converter)? {
        return Ok(DirectorySignatureResult {
            valid: true,
            key: Some("knxconv".to_string()),
            files: files.len(),
            error: None,
        });
    }

    Ok(DirectorySignatureResult {
        valid: false,
        key: None,
        files: files.len(),
        error: Some("Signature verification failed".to_string()),
    })
}

/// The symbols of a path in the order in which Windows sorts them. All of them
/// come before the digits, and the digits before the letters.
const SYMBOLS_IN_ORDER: &str = " !\"#$%&()*,./:;?@[\\]^_`{|}~+<=>";

/// How a character counts in the Windows word sort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum SortWeight {
    /// A symbol, by its place in [`SYMBOLS_IN_ORDER`].
    Symbol(usize),
    Digit(char),
    /// A letter in lower case, and the weight of its accent.
    Letter(char, u8),
    /// A hyphen or an apostrophe. A word sort passes over them, so that
    /// `co-op` stays beside `coop`.
    Ignored(char),
    /// A character whose place we do not know.
    Unknown(char),
}

impl SortWeight {
    fn of(ch: char) -> Self {
        // Accents by their Windows weight. It decides only between names
        // that are the same without their accents.
        const ACUTE: u8 = 14;
        const GRAVE: u8 = 15;
        const CIRCUMFLEX: u8 = 18;
        const DIAERESIS: u8 = 19;
        const TILDE: u8 = 25;
        const RING: u8 = 26;
        const CEDILLA: u8 = 28;

        // The capitals of Latin-1 have simple lower case forms.
        let lower = ch.to_lowercase().next().unwrap_or(ch);
        let accented = |base, accent| Self::Letter(base, accent);
        match lower {
            '-' | '\'' => Self::Ignored(lower),
            '0'..='9' => Self::Digit(lower),
            'a'..='z' => Self::Letter(lower, 0),
            'á' => accented('a', ACUTE),
            'à' => accented('a', GRAVE),
            'â' => accented('a', CIRCUMFLEX),
            'ä' => accented('a', DIAERESIS),
            'ã' => accented('a', TILDE),
            'å' => accented('a', RING),
            'ç' => accented('c', CEDILLA),
            'é' => accented('e', ACUTE),
            'è' => accented('e', GRAVE),
            'ê' => accented('e', CIRCUMFLEX),
            'ë' => accented('e', DIAERESIS),
            'í' => accented('i', ACUTE),
            'ì' => accented('i', GRAVE),
            'î' => accented('i', CIRCUMFLEX),
            'ï' => accented('i', DIAERESIS),
            'ñ' => accented('n', TILDE),
            'ó' => accented('o', ACUTE),
            'ò' => accented('o', GRAVE),
            'ô' => accented('o', CIRCUMFLEX),
            'ö' => accented('o', DIAERESIS),
            'õ' => accented('o', TILDE),
            'ú' => accented('u', ACUTE),
            'ù' => accented('u', GRAVE),
            'û' => accented('u', CIRCUMFLEX),
            'ü' => accented('u', DIAERESIS),
            'ý' => accented('y', ACUTE),
            'ÿ' => accented('y', DIAERESIS),
            _ => SYMBOLS_IN_ORDER.chars().position(|symbol| symbol == ch).map_or(Self::Unknown(ch), Self::Symbol),
        }
    }
}

/// What decides the place of a path, in this order.
#[derive(Default, PartialEq, Eq, PartialOrd, Ord)]
struct SortKey {
    characters: Vec<SortWeight>,
    accents: Vec<u8>,
    capitals: Vec<bool>,
    /// The hyphens and apostrophes, by the number of characters before them.
    ignored: Vec<(usize, char)>,
}

impl SortKey {
    fn of(path: &str) -> Self {
        let mut key = Self::default();
        for ch in path.chars() {
            let (character, accent) = match SortWeight::of(ch) {
                SortWeight::Ignored(ch) => {
                    key.ignored.push((key.characters.len(), ch));
                    continue;
                }
                SortWeight::Letter(base, accent) => (SortWeight::Letter(base, 0), accent),
                other => (other, 0),
            };
            key.characters.push(character);
            key.accents.push(accent);
            key.capitals.push(ch.is_uppercase());
        }
        key
    }
}

/// Compare two paths in the order of the Windows *word sort* (NLS, invariant
/// culture), which is the order of the entries in a directory digest.
///
/// Four things decide, each only where those before it leave a tie:
///
/// 1. the characters without accent and case, passing over hyphens and
///    apostrophes,
/// 2. the accents,
/// 3. the case, lower case first,
/// 4. the hyphens and apostrophes.
///
/// The weights are those of the Windows sorting table. The order reproduces
/// the signatures of real product and project archives, among them
/// directories with `ü`, `%`, `+` and parentheses in their file names and
/// with names that differ only in case.
///
/// TODO: Letters that count as two (`ß`, `æ`) and everything beyond Latin-1
/// are not covered, and [`sign_directory_contents`] refuses them.
fn wordsort_cmp(a: &str, b: &str) -> Ordering {
    SortKey::of(a).cmp(&SortKey::of(b))
}

/// Build the `path:hash,...` digest string, ordered the way ETS orders it.
///
/// ETS sorts the entries with the invariant culture of Windows, see
/// [`wordsort_cmp`].
fn build_digest_string(files: &[(String, &[u8])]) -> String {
    // Calculate SHA1 hash for each file, normalising the path to Windows style.
    let mut file_hashes: Vec<(String, String)> = files
        .iter()
        .map(|(path, content)| {
            let mut hasher = Sha1::new();
            hasher.update(content);
            let hash = BASE64.encode(hasher.finalize());
            (path.replace('/', "\\"), hash)
        })
        .collect();

    file_hashes.sort_by(|a, b| wordsort_cmp(&a.0, &b.0));

    file_hashes.iter().map(|(path, hash)| format!("{}:{}", path, hash)).collect::<Vec<_>>().join(",")
}

/// The first character that keeps a file with the name `path` out of a
/// signature, because its place in the order of the names is unknown.
pub fn unsignable_character(path: &str) -> Option<char> {
    path.chars().find(|character| matches!(SortWeight::of(*character), SortWeight::Unknown(_)))
}

/// Sign directory contents and return base64 signature.
pub fn sign_directory_contents(files: &[(String, &[u8])], key: &ConverterKey) -> Result<String, SigningError> {
    // A name in the wrong place gives a signature that our own verification
    // accepts, because it makes the same mistake, and that ETS rejects. So a
    // name with a character of unknown order is refused.
    for (path, _) in files {
        if let Some(character) = unsignable_character(path) {
            return Err(SigningError::UnsortableDigestPath { path: path.clone(), character });
        }
    }

    let digest = build_digest_string(files);
    let signature = sign_sha1(digest.as_bytes(), key)?;
    Ok(BASE64.encode(&signature))
}

/// Verify all hashes and signatures in a Hardware.xml content string.
pub fn verify_hardware_xml(
    hardware_xml: &str,
    app_program_hashes: &HashMap<String, String>,
) -> Result<HardwareVerificationResult, SigningError> {
    let mut result =
        HardwareVerificationResult { products: vec![], hardware2programs: vec![], registration_signatures: vec![] };

    // Parse XML
    let mut reader = Reader::from_str(hardware_xml);
    reader.config_mut().trim_text(true);

    let mut current_hardware_attrs: Option<HashMap<String, String>> = None;
    let mut current_hardware_id = String::new();
    let mut in_products = false;
    let mut in_hardware2programs = false;
    let mut current_product_attrs: Option<HashMap<String, String>> = None;
    let mut current_h2p_attrs: Option<HashMap<String, String>> = None;
    let mut current_app_refs: Vec<String> = vec![];
    let mut schema_version = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                let local_name_bytes = e.local_name();
                let name = std::str::from_utf8(local_name_bytes.as_ref()).unwrap_or("");

                match name {
                    "KNX" => {
                        let attrs = extract_attrs(&e);
                        schema_version = attrs
                            .get("xmlns")
                            .and_then(|namespace| crate::schema::schema_version_from_namespace(namespace));
                    }
                    "Hardware" => {
                        let attrs = extract_attrs(&e);
                        let id = attrs.get("Id").cloned().unwrap_or_default();
                        // Skip Hardware2Program elements (they have _HP- in ID)
                        if !id.contains("_HP-") && id.contains("_H-") {
                            current_hardware_id = id;
                            current_hardware_attrs = Some(attrs);
                        }
                    }
                    "Products" => {
                        in_products = true;
                    }
                    "Hardware2Programs" => {
                        in_hardware2programs = true;
                    }
                    "Product" if in_products => {
                        current_product_attrs = Some(extract_attrs(&e));
                    }
                    "Hardware2Program" if in_hardware2programs => {
                        current_h2p_attrs = Some(extract_attrs(&e));
                        current_app_refs.clear();
                    }
                    "ApplicationProgramRef" if current_h2p_attrs.is_some() => {
                        let attrs = extract_attrs(&e);
                        if let Some(ref_id) = attrs.get("RefId") {
                            current_app_refs.push(ref_id.clone());
                        }
                    }
                    "RegistrationInfo" => {
                        let attrs = extract_attrs(&e);
                        if let Some(sig) = attrs.get("RegistrationSignature") {
                            // Determine parent type and verify
                            if let Some(ref prod_attrs) = current_product_attrs {
                                if let Some(ref hw_attrs) = current_hardware_attrs {
                                    let parent_hash =
                                        compute_product_hash_bytes_for_schema(hw_attrs, prod_attrs, schema_version);
                                    let parent_id = prod_attrs.get("Id").cloned().unwrap_or_default();

                                    let sig_result = match verify_registration_signature(&attrs, &parent_hash, sig) {
                                        Ok(key) => RegistrationSignatureResult {
                                            parent_id,
                                            parent_type: "Product".to_string(),
                                            status: attrs.get("RegistrationStatus").cloned(),
                                            date: attrs.get("RegistrationDate").cloned(),
                                            number: attrs.get("RegistrationNumber").cloned(),
                                            valid: true,
                                            key: Some(key.to_string()),
                                            error: None,
                                        },
                                        Err(e) => RegistrationSignatureResult {
                                            parent_id,
                                            parent_type: "Product".to_string(),
                                            status: attrs.get("RegistrationStatus").cloned(),
                                            date: attrs.get("RegistrationDate").cloned(),
                                            number: attrs.get("RegistrationNumber").cloned(),
                                            valid: false,
                                            key: None,
                                            error: Some(e.to_string()),
                                        },
                                    };
                                    result.registration_signatures.push(sig_result);
                                }
                            } else if let Some(ref h2p_attrs) = current_h2p_attrs
                                && let Some(ref hw_attrs) = current_hardware_attrs
                            {
                                let h2p_app_hashes: Vec<String> = current_app_refs
                                    .iter()
                                    .filter_map(|r| app_program_hashes.get(r).cloned())
                                    .collect();

                                let parent_hash = compute_hardware2program_hash_bytes_for_schema(
                                    hw_attrs,
                                    h2p_attrs,
                                    &current_app_refs,
                                    if h2p_app_hashes.is_empty() { None } else { Some(&h2p_app_hashes) },
                                    schema_version,
                                );
                                let parent_id = h2p_attrs.get("Id").cloned().unwrap_or_default();

                                let sig_result = match verify_registration_signature(&attrs, &parent_hash, sig) {
                                    Ok(key) => RegistrationSignatureResult {
                                        parent_id,
                                        parent_type: "Hardware2Program".to_string(),
                                        status: attrs.get("RegistrationStatus").cloned(),
                                        date: attrs.get("RegistrationDate").cloned(),
                                        number: attrs.get("RegistrationNumber").cloned(),
                                        valid: true,
                                        key: Some(key.to_string()),
                                        error: None,
                                    },
                                    Err(e) => RegistrationSignatureResult {
                                        parent_id,
                                        parent_type: "Hardware2Program".to_string(),
                                        status: attrs.get("RegistrationStatus").cloned(),
                                        date: attrs.get("RegistrationDate").cloned(),
                                        number: attrs.get("RegistrationNumber").cloned(),
                                        valid: false,
                                        key: None,
                                        error: Some(e.to_string()),
                                    },
                                };
                                result.registration_signatures.push(sig_result);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                let local_name_bytes = e.local_name();
                let name = std::str::from_utf8(local_name_bytes.as_ref()).unwrap_or("");
                match name {
                    "Hardware" => {
                        current_hardware_attrs = None;
                        current_hardware_id.clear();
                    }
                    "Products" => {
                        in_products = false;
                    }
                    "Hardware2Programs" => {
                        in_hardware2programs = false;
                    }
                    "Product" => {
                        // Verify product hash if present
                        if let (Some(hw_attrs), Some(prod_attrs)) = (&current_hardware_attrs, &current_product_attrs)
                            && let Some(expected_hash) = prod_attrs.get("Hash")
                        {
                            let computed_hash = BASE64.encode(compute_product_hash_bytes_for_schema(
                                hw_attrs,
                                prod_attrs,
                                schema_version,
                            ));
                            let id = prod_attrs.get("Id").cloned().unwrap_or_default();

                            result.products.push(ProductHashResult {
                                id,
                                hardware_id: current_hardware_id.clone(),
                                expected: expected_hash.clone(),
                                computed: computed_hash.clone(),
                                valid: expected_hash == &computed_hash,
                            });
                        }
                        current_product_attrs = None;
                    }
                    "Hardware2Program" => {
                        // Verify H2P hash if present
                        if let (Some(hw_attrs), Some(h2p_attrs)) = (&current_hardware_attrs, &current_h2p_attrs)
                            && let Some(expected_hash) = h2p_attrs.get("Hash")
                        {
                            let h2p_app_hashes: Vec<String> =
                                current_app_refs.iter().filter_map(|r| app_program_hashes.get(r).cloned()).collect();

                            let computed_hash = BASE64.encode(compute_hardware2program_hash_bytes_for_schema(
                                hw_attrs,
                                h2p_attrs,
                                &current_app_refs,
                                if h2p_app_hashes.is_empty() { None } else { Some(&h2p_app_hashes) },
                                schema_version,
                            ));

                            let id = h2p_attrs.get("Id").cloned().unwrap_or_default();

                            result.hardware2programs.push(Hardware2ProgramHashResult {
                                id,
                                hardware_id: current_hardware_id.clone(),
                                expected: expected_hash.clone(),
                                computed: computed_hash.clone(),
                                valid: expected_hash == &computed_hash,
                                app_refs: current_app_refs.clone(),
                                app_hashes_found: h2p_app_hashes.len(),
                            });
                        }
                        current_h2p_attrs = None;
                        current_app_refs.clear();
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(error) => return Err(SigningError::XmlRead(error)),
            _ => {}
        }
    }

    Ok(result)
}

/// Extract attributes from an XML element as a HashMap, unescaped.
///
/// Registration hashes cover the unescaped value, so entity references are
/// resolved first: a product text `L&amp;J` is hashed as `L&J`, which is what
/// the product hashes of vendor packages with such texts match. An attribute
/// that is not UTF-8 or carries an unknown entity is left out, which makes the
/// hash check fail instead of passing on a guessed value.
pub(super) fn extract_attrs(e: &BytesStart) -> HashMap<String, String> {
    let mut attrs = HashMap::new();
    for attr in e.attributes().flatten() {
        if let (Ok(key), Ok(value)) = (std::str::from_utf8(attr.key.as_ref()), attr.unescape_value()) {
            attrs.insert(key.to_string(), value.into_owned());
        }
    }
    attrs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn converter_key() -> ConverterKey {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join("converter_key.xml");
        ConverterKey::from_file(path).expect("converter key loads")
    }

    #[test]
    fn test_sign_and_verify_registration() {
        let parent_hash = vec![0u8; 20]; // Dummy hash

        let signature =
            create_registration_signature(&parent_hash, "Registered", None, &converter_key()).expect("sign");

        // The signature should be valid base64
        assert!(BASE64.decode(&signature).is_ok());

        // Verify the signature
        let mut reg_attrs = HashMap::new();
        reg_attrs.insert("RegistrationStatus".to_string(), "Registered".to_string());

        let key = verify_registration_signature(&reg_attrs, &parent_hash, &signature).expect("verify");
        assert_eq!(key, KeyType::Converter);
    }

    #[test]
    fn test_sign_directory() {
        let files = vec![
            ("test.txt".to_string(), b"hello world".as_slice()),
            ("folder\\file.xml".to_string(), b"<xml/>".as_slice()),
        ];

        let signature = sign_directory_contents(&files, &converter_key()).expect("sign");
        assert!(BASE64.decode(&signature).is_ok());

        // Verify
        let result = verify_directory_signature(&files, &signature).expect("verify");
        assert!(result.valid);
        assert_eq!(result.key.as_deref(), Some("knxconv"));

        let result = verify_directory_signature(&files, &format!("\u{feff}{signature}"))
            .expect("BOM-prefixed ETS signature verifies");
        assert!(result.valid);
    }

    // ==========================================================================
    // Windows NLS word-sort ordering
    // ==========================================================================
    //
    // ETS signs on Windows/.NET, whose default string comparer is the NLS *word
    // sort*. That orders punctuation-bearing filenames differently than ICU (used
    // by .NET off Windows), so ICU cannot reproduce ETS-signed directory digests
    // whose filenames contain spaces/underscores (e.g. the MDT Glass Push Button
    // DB). These assertions lock the ordering in; they are the same cases the
    // upstream tooling validated against four real MDT product signatures.

    fn wordsorted(names: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        v.sort_by(|a, b| wordsort_cmp(a, b));
        v
    }

    #[test]
    fn wordsort_punctuation_sorts_before_alphanumerics() {
        // The distinguishing rule vs ICU/ordinal: space/underscore/period sort
        // *before* digits and letters. This is what flips Symbol1_/Symbol10/
        // Symbol2 and "Jal Offen"/"JalX"-style names into ETS's order.
        assert_eq!(wordsorted(&["a0", "a_b", "aa"]), ["a_b", "a0", "aa"]);
        assert_eq!(wordsorted(&["Jal Offen", "JalMitte"]), ["Jal Offen", "JalMitte"]);
        assert_eq!(wordsorted(&["Symbol10", "Symbol1_Balken", "Symbol2"]), ["Symbol1_Balken", "Symbol10", "Symbol2"],);
    }

    #[test]
    fn wordsort_digits_before_letters_case_insensitive() {
        assert_eq!(wordsorted(&["b", "A", "1"]), ["1", "A", "b"]);
        // The case decides only between names that are otherwise the same.
        assert_eq!(wordsorted(&["TW_75%.PNG", "TW_75%.png"]), ["TW_75%.png", "TW_75%.PNG"]);
        assert_eq!(wordsorted(&["symbol2", "Symbol1"]), ["Symbol1", "symbol2"]);
    }

    #[test]
    fn wordsort_puts_the_extension_before_the_path_separator() {
        // "Baggages.xml" precedes the "Baggages\\..." subtree because '.'
        // comes before '\\' among the symbols.
        assert_eq!(wordsorted(&["Baggages\\x.png", "Baggages.xml"]), ["Baggages.xml", "Baggages\\x.png"],);
    }

    #[test]
    fn wordsort_symbols_have_an_order_of_their_own() {
        assert_eq!(wordsorted(&["help_de-DE.zip", "help.zip"]), ["help.zip", "help_de-DE.zip"]);
        assert_eq!(wordsorted(&["a+", "a_", "a.", "a%", "a "]), ["a ", "a%", "a.", "a_", "a+"]);
    }

    #[test]
    fn wordsort_passes_over_hyphens() {
        assert_eq!(wordsorted(&["co-op", "coop", "con"]), ["con", "coop", "co-op"]);
    }

    #[test]
    fn wordsort_accents_decide_only_between_equal_names() {
        assert_eq!(wordsorted(&["Beta.png", "Ärger.png", "Arger.png"]), ["Arger.png", "Ärger.png", "Beta.png"]);
        assert_eq!(wordsorted(&["grün.png", "gruen.png", "grun_1.png"]), ["gruen.png", "grün.png", "grun_1.png"]);
    }

    #[test]
    fn signing_refuses_a_name_of_unknown_order() {
        let files = vec![("Straße.png".to_string(), b"content".as_slice())];
        let err = sign_directory_contents(&files, &converter_key()).expect_err("the place of the letter is unknown");
        assert!(matches!(err, SigningError::UnsortableDigestPath { character: 'ß', .. }), "got: {err}");
    }
}
