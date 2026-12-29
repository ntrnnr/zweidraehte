//! What a Master Data document has names for: the datapoint types, and the
//! types of functions a building can have, in all its languages.
//!
//! This is what an editor offers to choose from. It is read apart from
//! [`MasterData`](crate::MasterData), which commissioning loads for every
//! product and which has no use for names and translations.
//!
//! The uses of a room are left out on purpose. The document numbers them
//! (`SU-1`), but newer projects name them by tags such as `tag:kitchen`, which
//! are in no document.

use std::collections::BTreeMap;
use std::str::FromStr;

use quick_xml::de::from_str;
use serde::Deserialize;

use crate::MasterDataError;
use crate::schema::Languages;
use crate::schema::schema_version_from_namespace;

mod format;

pub use format::{
    Content, DecodedPart, EncodeError, EncodedValue, EntryProblem, Format, Input, InputPart, WrongLength,
};
use format::{FormatElement, Parts};

/// The names of one Master Data document.
#[derive(Debug, Clone, PartialEq)]
pub struct Vocabulary {
    schema: u16,
    version: u64,
    datapoint_types: DatapointTypes,
    function_types: Vec<FunctionType>,
}

impl Vocabulary {
    pub fn datapoint_types(&self) -> &DatapointTypes {
        &self.datapoint_types
    }

    /// The types of functions, in the order of the document.
    pub fn function_types(&self) -> &[FunctionType] {
        &self.function_types
    }

    /// Whether these names are of a newer document than `other`. Documents
    /// are numbered anew with each project schema, so that goes first.
    pub fn is_newer_than(&self, other: &Self) -> bool {
        (self.schema, self.version) > (other.schema, other.version)
    }
}

/// A kind of function that a building can have, such as a light that is
/// dimmed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FunctionType {
    /// As a project names it, such as `FT-1`.
    pub id: String,
    pub text: Text,
    /// Another one has taken its place. Projects that have it keep it.
    pub is_deprecated: bool,
    /// What the group addresses of such a function do.
    pub points: Vec<FunctionTypePoint>,
}

/// One of the things that a function of a type has a group address for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FunctionTypePoint {
    /// As a project names it, such as `SwitchOnOff`.
    pub role: String,
    /// What it is, such as `switching`.
    pub text: Text,
}

/// The datapoint types of one Master Data document, in its order.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DatapointTypes(Vec<MainType>);

/// A main type, which decides how a value is encoded.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct MainType {
    pub number: u16,
    /// What it is, such as `1-bit`.
    pub text: Text,
    pub subtypes: Vec<Subtype>,
}

/// A subtype, which decides what a value means.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Subtype {
    pub main: u16,
    pub number: u16,
    /// Its name in the standard, such as `DPT_Switch`.
    pub name: String,
    /// What it is, such as `switch`.
    pub text: Text,
    /// How to read a value. `None` if the document does not say, or says
    /// something that cannot be true.
    pub format: Option<Format>,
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
        &self.0
    }

    /// The main type with this number.
    pub fn find_main(&self, number: u16) -> Option<&MainType> {
        self.0.iter().find(|main_type| main_type.number == number)
    }

    /// The subtype a project calls `id`.
    pub fn find(&self, id: &str) -> Option<&Subtype> {
        let (main, number) = id.split_once('.')?;
        let (main, number) = (main.parse::<u16>().ok()?, number.parse::<u16>().ok()?);

        let main = self.find_main(main)?;
        main.subtypes.iter().find(|subtype| subtype.number == number)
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
    master_data: ContentElement,
}

#[derive(Deserialize)]
struct ContentElement {
    #[serde(rename = "@Version")]
    version: String,
    #[serde(rename = "DatapointTypes", default)]
    datapoint_types: TypeList,
    #[serde(rename = "DatapointRoles", default)]
    roles: RoleList,
    #[serde(rename = "FunctionTypes", default)]
    function_types: FunctionTypeList,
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
    #[serde(rename = "@SizeInBit", default)]
    size: usize,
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
    #[serde(rename = "Format", default)]
    format: FormatElement,
}

#[derive(Default, Deserialize)]
struct RoleList {
    #[serde(rename = "DatapointRole", default)]
    roles: Vec<RoleElement>,
}

#[derive(Deserialize)]
struct RoleElement {
    #[serde(rename = "@Id")]
    id: String,
    #[serde(rename = "@Name")]
    name: String,
}

#[derive(Default, Deserialize)]
struct FunctionTypeList {
    #[serde(rename = "FunctionType", default)]
    types: Vec<FunctionTypeElement>,
}

#[derive(Deserialize)]
struct FunctionTypeElement {
    #[serde(rename = "@Id")]
    id: String,
    #[serde(rename = "@Text", default)]
    text: String,
    #[serde(rename = "@Status", default)]
    status: String,
    #[serde(rename = "FunctionPoint", default)]
    points: Vec<FunctionPointElement>,
}

#[derive(Deserialize)]
struct FunctionPointElement {
    #[serde(rename = "@Id")]
    id: String,
    #[serde(rename = "@Text", default)]
    text: String,
    #[serde(rename = "@Role", default)]
    role: String,
}

impl FromStr for Vocabulary {
    type Err = MasterDataError;

    fn from_str(xml: &str) -> Result<Self, Self::Err> {
        let Document { namespace, master_data } = from_str(xml).map_err(MasterDataError::Xml)?;
        let ContentElement { version, datapoint_types, roles, function_types, languages } = master_data;

        let schema = schema_version_from_namespace(&namespace)
            .ok_or(MasterDataError::MissingSchema { namespace: Some(namespace).filter(|name| !name.is_empty()) })?;
        let version = version.parse().map_err(|_| MasterDataError::InvalidTableVersion { version })?;

        // The languages translate everything in the document, in units that
        // are of no interest here. What is wanted is the texts by the ID of
        // what they belong to. A document can have the same language twice,
        // each with some of them.
        let mut translations: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for language in languages.languages {
            let elements = language.translation_units.into_iter().flat_map(|unit| unit.elements);

            let is_wanted = |id: &str| ["DP", "FT-", "FP-"].iter().any(|prefix| id.starts_with(prefix));
            for element in elements.filter(|element| is_wanted(&element.ref_id)) {
                let text = element.translations.into_iter().find(|text| text.attribute_name == "Text");

                if let Some(text) = text {
                    translations.entry(element.ref_id).or_default().insert(language.identifier.clone(), text.text);
                }
            }
        }

        let mut text = |id: &str, default| Text { default, translations: translations.remove(id).unwrap_or_default() };
        let subtypes = datapoint_types.types.iter().flat_map(|main| &main.subtypes.types);
        let parts = Parts::new(subtypes.map(|subtype| &subtype.format));
        let main_types = datapoint_types.types.into_iter().map(|main| {
            let subtypes = main.subtypes.types.into_iter().map(|subtype| Subtype {
                main: main.number,
                number: subtype.number,
                name: subtype.name.trim().to_owned(),
                text: text(&subtype.id, subtype.text),
                format: parts.resolve(subtype.format, main.size),
            });
            let subtypes = subtypes.collect();

            MainType { number: main.number, text: text(&main.id, main.text), subtypes }
        });

        let datapoint_types = DatapointTypes(main_types.collect());

        // A project names a role by its name, and the document by its ID.
        let roles: BTreeMap<String, String> = roles.roles.into_iter().map(|role| (role.id, role.name)).collect();
        let function_types = function_types.types.into_iter().map(|function| {
            let points = function.points.into_iter().filter_map(|point| {
                Some(FunctionTypePoint { role: roles.get(&point.role)?.clone(), text: text(&point.id, point.text) })
            });
            let points = points.collect();

            FunctionType {
                is_deprecated: function.status == "deprecated",
                text: text(&function.id, function.text),
                id: function.id,
                points,
            }
        });
        let function_types = function_types.collect();

        Ok(Self { schema, version, datapoint_types, function_types })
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
              <DatapointRoles><DatapointRole Id="DR-1" Number="1" Name="SwitchOnOff"/></DatapointRoles>
              <FunctionTypes>
                <FunctionType Id="FT-0" Number="0" Text="custom"/>
                <FunctionType Id="FT-1" Number="1" Text="switchable light">
                  <FunctionPoint Id="FP-1_DR-1" Text="switching" DatapointType="DPST-1-1" Role="DR-1" Characteristics="central"/>
                  <FunctionPoint Id="FP-1_DR-9" Text="of no role" Role="DR-9"/>
                </FunctionType>
                <FunctionType Id="FT-2" Number="2" Text="dimmable light" Status="deprecated"/>
              </FunctionTypes>
              <Languages><Language Identifier="de-DE"><TranslationUnit RefId="MD-1" Version="1">
                <TranslationElement RefId="DPT-1"><Translation AttributeName="Text" Text="1-Bit" /></TranslationElement>
                <TranslationElement RefId="DPST-1-1">
                  <Translation AttributeName="Name" Text="another attribute" />
                  <Translation AttributeName="Text" Text="Schalten" />
                </TranslationElement>
                <TranslationElement RefId="FT-1"><Translation AttributeName="Text" Text="Licht schalten"/></TranslationElement>
                <TranslationElement RefId="FP-1_DR-1"><Translation AttributeName="Text" Text="Schalten"/></TranslationElement>
              </TranslationUnit></Language></Languages>
            </MasterData></KNX>"#
        )
    }

    fn vocabulary(schema: u16, version: u64) -> Vocabulary {
        document(schema, version).parse().expect("the document is valid")
    }

    #[test]
    fn a_type_is_found_as_a_project_spells_it() {
        let vocabulary = vocabulary(23, 7);
        let types = vocabulary.datapoint_types();

        let switch = types.find("1.001").expect("the type is defined");
        assert_eq!((switch.id().as_str(), switch.name.as_str()), ("1.001", "DPT_Switch"));
        assert_eq!(types.find("12.1200").map(Subtype::id).as_deref(), Some("12.1200"));

        for unknown in ["1.003", "2.001", "1", "", "1.x"] {
            assert_eq!(types.find(unknown), None, "{unknown}");
        }
    }

    #[test]
    fn a_text_without_a_translation_stays_as_it_is() {
        let vocabulary = vocabulary(23, 7);
        let types = vocabulary.datapoint_types();
        let text = |id, language| types.find(id).expect("the type is defined").text.in_language(language);

        assert_eq!(text("1.001", "de-DE"), "Schalten");
        assert_eq!(text("1.001", "fr-FR"), "switch");
        assert_eq!(text("1.002", "de-DE"), "boolean");
        assert_eq!(types.main_types()[0].text.in_language("de-DE"), "1-Bit");
    }

    #[test]
    fn a_newer_schema_is_newer_whatever_the_number_of_its_document() {
        assert!(vocabulary(23, 1).is_newer_than(&vocabulary(20, 300)));
        assert!(vocabulary(20, 10).is_newer_than(&vocabulary(20, 9)));
        assert!(!vocabulary(20, 9).is_newer_than(&vocabulary(20, 9)));
    }

    #[test]
    fn a_function_has_the_roles_that_a_project_can_name() {
        let vocabulary = vocabulary(23, 7);
        let [custom, light, old] = vocabulary.function_types() else { panic!("there are three") };
        assert!(custom.points.is_empty());
        assert!(old.is_deprecated && !light.is_deprecated);

        assert_eq!((light.id.as_str(), light.text.in_language("de-DE")), ("FT-1", "Licht schalten"));
        let [switching] = light.points.as_slice() else { panic!("the other one has no role") };
        assert_eq!((switching.role.as_str(), switching.text.in_language("de-DE")), ("SwitchOnOff", "Schalten"));
    }

    #[test]
    fn a_document_without_names_has_none() {
        let empty = r#"<KNX xmlns="http://knx.org/xml/project/20"><MasterData Version="1"/></KNX>"#;
        let empty: Vocabulary = empty.parse().expect("the document is valid");
        assert!(empty.datapoint_types().main_types().is_empty() && empty.function_types().is_empty());

        let nameless = r#"<KNX><MasterData Version="1"/></KNX>"#;
        assert!(matches!(nameless.parse::<Vocabulary>(), Err(MasterDataError::MissingSchema { .. })));
    }
}
