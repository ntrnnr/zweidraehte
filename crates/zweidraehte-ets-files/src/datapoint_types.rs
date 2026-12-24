//! The datapoint types that a Master Data document defines, with their names
//! in all its languages.
//!
//! This is what an editor offers to choose from. It is read apart from
//! [`MasterData`](crate::MasterData), which commissioning loads for every
//! product and which has no use for names and translations.

use std::collections::BTreeMap;
use std::str::FromStr;

use quick_xml::de::from_str;
use serde::Deserialize;

use crate::MasterDataError;
use crate::schema::Languages;
use crate::schema::schema_version_from_namespace;

/// The types of one Master Data document, in its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatapointTypes {
    schema: u16,
    version: u64,
    main_types: Vec<MainType>,
}

/// A main type, which decides how a value is encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MainType {
    pub number: u16,
    /// What it is, such as `1-bit`.
    pub text: Text,
    pub subtypes: Vec<Subtype>,
}

/// A subtype, which decides what a value means.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Subtype {
    pub main: u16,
    pub number: u16,
    /// Its name in the standard, such as `DPT_Switch`.
    pub name: String,
    /// What it is, such as `switch`.
    pub text: Text,
}

impl Subtype {
    /// As a project spells it: `1.001`.
    pub fn id(&self) -> String {
        format!("{}.{:03}", self.main, self.number)
    }
}

/// A text of the document with its translations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Text {
    default: String,
    translations: BTreeMap<String, String>,
}

impl Text {
    /// The text in `language`, such as `de-DE`, or else the default one,
    /// which is English.
    pub fn in_language(&self, language: &str) -> &str {
        self.translations.get(language).unwrap_or(&self.default)
    }
}

impl DatapointTypes {
    pub fn main_types(&self) -> &[MainType] {
        &self.main_types
    }

    /// The main type with this number.
    pub fn find_main(&self, number: u16) -> Option<&MainType> {
        self.main_types.iter().find(|main_type| main_type.number == number)
    }

    /// The subtype a project calls `id`.
    pub fn find(&self, id: &str) -> Option<&Subtype> {
        let (main, number) = id.split_once('.')?;
        let (main, number) = (main.parse::<u16>().ok()?, number.parse::<u16>().ok()?);

        let main = self.find_main(main)?;
        main.subtypes.iter().find(|subtype| subtype.number == number)
    }

    /// Whether these types are of a newer document than `other`. Documents
    /// are numbered anew with each project schema, so that goes first.
    pub fn is_newer_than(&self, other: &Self) -> bool {
        (self.schema, self.version) > (other.schema, other.version)
    }
}

// ================================================================================
// Reading
// ================================================================================

#[derive(Deserialize)]
struct Document {
    #[serde(rename = "@xmlns", default)]
    namespace: String,
    #[serde(rename = "MasterData")]
    master_data: Content,
}

#[derive(Deserialize)]
struct Content {
    #[serde(rename = "@Version")]
    version: String,
    #[serde(rename = "DatapointTypes", default)]
    datapoint_types: TypeList,
    #[serde(rename = "Languages", default)]
    languages: Languages,
}

#[derive(Default, Deserialize)]
struct TypeList {
    #[serde(rename = "DatapointType", default)]
    types: Vec<TypeElement>,
}

#[derive(Deserialize)]
struct TypeElement {
    #[serde(rename = "@Id")]
    id: String,
    #[serde(rename = "@Number")]
    number: u16,
    #[serde(rename = "@Text", default)]
    text: String,
    #[serde(rename = "DatapointSubtypes", default)]
    subtypes: SubtypeList,
}

#[derive(Default, Deserialize)]
struct SubtypeList {
    #[serde(rename = "DatapointSubtype", default)]
    types: Vec<SubtypeElement>,
}

#[derive(Deserialize)]
struct SubtypeElement {
    #[serde(rename = "@Id")]
    id: String,
    #[serde(rename = "@Number")]
    number: u16,
    #[serde(rename = "@Name", default)]
    name: String,
    #[serde(rename = "@Text", default)]
    text: String,
}

impl FromStr for DatapointTypes {
    type Err = MasterDataError;

    fn from_str(xml: &str) -> Result<Self, Self::Err> {
        let Document { namespace, master_data } = from_str(xml).map_err(MasterDataError::Xml)?;
        let Content { version, datapoint_types, languages } = master_data;

        let schema = schema_version_from_namespace(&namespace)
            .ok_or(MasterDataError::MissingSchema { namespace: Some(namespace).filter(|name| !name.is_empty()) })?;
        let version = version.parse().map_err(|_| MasterDataError::InvalidTableVersion { version })?;

        // The languages translate everything in the document, in units that
        // are of no interest here. What is wanted is the texts by the ID of
        // what they belong to.
        let mut translations: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for language in languages.languages {
            let elements = language.translation_units.into_iter().flat_map(|unit| unit.elements);

            for element in elements.filter(|element| element.ref_id.starts_with("DP")) {
                let text = element.translations.into_iter().find(|text| text.attribute_name == "Text");

                if let Some(text) = text {
                    translations.entry(element.ref_id).or_default().insert(language.identifier.clone(), text.text);
                }
            }
        }

        let mut text = |id: &str, default| Text { default, translations: translations.remove(id).unwrap_or_default() };
        let main_types = datapoint_types.types.into_iter().map(|main| {
            let subtypes = main.subtypes.types.into_iter().map(|subtype| Subtype {
                main: main.number,
                number: subtype.number,
                name: subtype.name.trim().to_owned(),
                text: text(&subtype.id, subtype.text),
            });
            let subtypes = subtypes.collect();

            MainType { number: main.number, text: text(&main.id, main.text), subtypes }
        });

        Ok(Self { schema, version, main_types: main_types.collect() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(schema: u16, version: u64) -> String {
        format!(
            r#"<KNX xmlns="http://knx.org/xml/project/{schema}"><MasterData Id="MD-1" Version="{version}">
              <DatapointTypes>
                <DatapointType Id="DPT-1" Number="1" Name="1.xxx" Text="1-bit" SizeInBit="1" PDT="PDT-50">
                  <DatapointSubtypes>
                    <DatapointSubtype Id="DPST-1-1" Number="1" Name="DPT_Switch" Text="switch" Default="true">
                      <Format><Bit Id="DPST-1-1_F-1" Cleared="Off" Set="On" /></Format>
                    </DatapointSubtype>
                    <DatapointSubtype Id="DPST-1-2" Number="2" Name="DPT_Bool" Text="boolean" />
                  </DatapointSubtypes>
                </DatapointType>
                <DatapointType Id="DPT-12" Number="12" Text="4-byte unsigned value" SizeInBit="32">
                  <DatapointSubtypes>
                    <DatapointSubtype Id="DPST-12-1200" Number="1200" Name="DPT_VolumeLiquid_Litre " Text="volume" />
                  </DatapointSubtypes>
                </DatapointType>
              </DatapointTypes>
              <Languages><Language Identifier="de-DE"><TranslationUnit RefId="MD-1" Version="1">
                <TranslationElement RefId="DPT-1"><Translation AttributeName="Text" Text="1-Bit" /></TranslationElement>
                <TranslationElement RefId="DPST-1-1">
                  <Translation AttributeName="Name" Text="another attribute" />
                  <Translation AttributeName="Text" Text="Schalten" />
                </TranslationElement>
              </TranslationUnit></Language></Languages>
            </MasterData></KNX>"#
        )
    }

    fn types(schema: u16, version: u64) -> DatapointTypes {
        document(schema, version).parse().expect("the document is valid")
    }

    #[test]
    fn a_type_is_found_as_a_project_spells_it() {
        let types = types(23, 7);

        let switch = types.find("1.001").expect("the type is defined");
        assert_eq!((switch.id().as_str(), switch.name.as_str()), ("1.001", "DPT_Switch"));
        assert_eq!(types.find("12.1200").map(Subtype::id).as_deref(), Some("12.1200"));

        for unknown in ["1.003", "2.001", "1", "", "1.x"] {
            assert_eq!(types.find(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn a_text_without_a_translation_stays_as_it_is() {
        let types = types(23, 7);
        let text = |id, language| types.find(id).expect("the type is defined").text.in_language(language);

        assert_eq!(text("1.001", "de-DE"), "Schalten");
        assert_eq!(text("1.001", "fr-FR"), "switch");
        assert_eq!(text("1.002", "de-DE"), "boolean");
        assert_eq!(types.main_types()[0].text.in_language("de-DE"), "1-Bit");
    }

    #[test]
    fn a_newer_schema_is_newer_whatever_the_number_of_its_document() {
        assert!(types(23, 1).is_newer_than(&types(20, 300)));
        assert!(types(20, 10).is_newer_than(&types(20, 9)));
        assert!(!types(20, 9).is_newer_than(&types(20, 9)));
    }

    #[test]
    fn a_document_without_types_has_none() {
        let empty = r#"<KNX xmlns="http://knx.org/xml/project/20"><MasterData Version="1"/></KNX>"#;
        assert!(empty.parse::<DatapointTypes>().expect("the document is valid").main_types().is_empty());

        let nameless = r#"<KNX><MasterData Version="1"/></KNX>"#;
        assert!(matches!(nameless.parse::<DatapointTypes>(), Err(MasterDataError::MissingSchema { .. })));
    }
}
