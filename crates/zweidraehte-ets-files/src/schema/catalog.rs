//! Catalog MTXML schema types.

use serde::{Deserialize, Serialize};

// ============================================================================
// Catalog MTXML Schema Types
// ============================================================================

/// Root element for Catalog MTXML files.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename = "KNX")]
pub struct CatalogKnx {
    #[serde(rename = "@xmlns:xsi", alias = "@xsi", default, skip_serializing_if = "String::is_empty")]
    pub xmlns_xsi: String,
    #[serde(rename = "@xmlns:xsd", alias = "@xsd", default, skip_serializing_if = "String::is_empty")]
    pub xmlns_xsd: String,
    #[serde(rename = "@CreatedBy", default, skip_serializing_if = "String::is_empty")]
    pub created_by: String,
    #[serde(rename = "@ToolVersion", default, skip_serializing_if = "String::is_empty")]
    pub tool_version: String,
    #[serde(rename = "@xmlns")]
    pub xmlns: String,
    #[serde(rename = "ManufacturerData")]
    pub manufacturer_data: CatalogManufacturerData,
}

impl Default for CatalogKnx {
    fn default() -> Self {
        Self {
            xmlns_xsi: "http://www.w3.org/2001/XMLSchema-instance".to_string(),
            xmlns_xsd: "http://www.w3.org/2001/XMLSchema".to_string(),
            created_by: "zweidraehte".to_string(),
            tool_version: "0.1.0".to_string(),
            xmlns: "http://knx.org/xml/project/23".to_string(),
            manufacturer_data: CatalogManufacturerData::default(),
        }
    }
}

/// ManufacturerData wrapper for Catalog files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CatalogManufacturerData {
    #[serde(rename = "Manufacturer")]
    pub manufacturer: CatalogManufacturer,
}

/// Manufacturer element containing Catalog definitions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CatalogManufacturer {
    #[serde(rename = "@RefId")]
    pub ref_id: String,
    #[serde(rename = "Catalog")]
    pub catalog: Catalog,
}

/// Catalog container.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Catalog {
    #[serde(rename = "CatalogSection", default)]
    pub catalog_sections: Vec<CatalogSection>,
}

/// Catalog section (category) containing items and nested subsections.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogSection {
    #[serde(rename = "@Id")]
    pub id: String,
    #[serde(rename = "@Name")]
    pub name: String,
    #[serde(rename = "@Number")]
    pub number: String,
    /// Optional in the KNX schema (only `ApplicationProgram` requires it);
    /// older and converted products omit it. Empty means "not declared".
    #[serde(rename = "@DefaultLanguage", default)]
    pub default_language: String,
    #[serde(rename = "CatalogItem", default, skip_serializing_if = "Vec::is_empty")]
    pub catalog_items: Vec<CatalogItem>,
    #[serde(rename = "CatalogSection", default, skip_serializing_if = "Vec::is_empty")]
    pub subsections: Vec<CatalogSection>,
}

impl Default for CatalogSection {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            number: "1".to_string(),
            default_language: "en-US".to_string(),
            catalog_items: vec![],
            subsections: vec![],
        }
    }
}

/// Catalog item linking product to hardware/application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogItem {
    #[serde(rename = "@Id")]
    pub id: String,
    #[serde(rename = "@Name")]
    pub name: String,
    #[serde(rename = "@Number")]
    pub number: String,
    #[serde(rename = "@ProductRefId")]
    pub product_ref_id: String,
    #[serde(rename = "@Hardware2ProgramRefId")]
    pub hardware2program_ref_id: String,
    /// Optional in the KNX schema (only `ApplicationProgram` requires it);
    /// older and converted products omit it. Empty means "not declared".
    #[serde(rename = "@DefaultLanguage", default)]
    pub default_language: String,
}

impl Default for CatalogItem {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            number: "1".to_string(),
            product_ref_id: String::new(),
            hardware2program_ref_id: String::new(),
            default_language: "en-US".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CatalogSection;

    /// The schema lets items and sections of one level come in any order, and
    /// there are packages that make use of it.
    #[test]
    fn a_section_can_have_an_item_between_two_sections() {
        let section: CatalogSection = crate::xml::from_str(
            r#"<CatalogSection Id="CS-1" Name="All" Number="1">
                <CatalogSection Id="CS-2" Name="Switches" Number="1"/>
                <CatalogItem Id="CI-1" Name="Interface" Number="1" ProductRefId="P-1" Hardware2ProgramRefId="HP-1"/>
                <CatalogSection Id="CS-3" Name="Dimmers" Number="2"/>
            </CatalogSection>"#,
        )
        .expect("the order is allowed");

        let sections: Vec<_> = section.subsections.iter().map(|section| section.name.as_str()).collect();
        assert_eq!((sections, section.catalog_items.len()), (vec!["Switches", "Dimmers"], 1));
    }
}
