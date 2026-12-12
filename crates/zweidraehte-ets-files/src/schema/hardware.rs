//! Hardware MTXML schema types.

use serde::{Deserialize, Serialize};

// ============================================================================
// Hardware MTXML Schema Types
// ============================================================================

/// Root element for Hardware MTXML files.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename = "KNX")]
pub struct HardwareKnx {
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
    pub manufacturer_data: HardwareManufacturerData,
}

impl Default for HardwareKnx {
    fn default() -> Self {
        Self {
            xmlns_xsi: "http://www.w3.org/2001/XMLSchema-instance".to_string(),
            xmlns_xsd: "http://www.w3.org/2001/XMLSchema".to_string(),
            created_by: "zweidraehte".to_string(),
            tool_version: "0.1.0".to_string(),
            xmlns: "http://knx.org/xml/project/23".to_string(),
            manufacturer_data: HardwareManufacturerData::default(),
        }
    }
}

/// ManufacturerData wrapper for Hardware files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HardwareManufacturerData {
    #[serde(rename = "Manufacturer")]
    pub manufacturer: HardwareManufacturer,
}

/// Manufacturer element containing Hardware definitions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HardwareManufacturer {
    #[serde(rename = "@RefId")]
    pub ref_id: String,
    #[serde(rename = "Hardware")]
    pub hardware: HardwareContainer,
}

/// Container for Hardware elements.
///
/// Wraps a `Vec<Hardware>` but serializes each element as `<Hardware>`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HardwareContainer {
    #[serde(rename = "Hardware", default)]
    pub hardware: Vec<Hardware>,
}

/// Hardware definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hardware {
    #[serde(rename = "@Id")]
    pub id: String,
    #[serde(rename = "@Name")]
    pub name: String,
    #[serde(rename = "@SerialNumber")]
    pub serial_number: String,
    #[serde(rename = "@VersionNumber")]
    pub version_number: u16,
    #[serde(rename = "@BusCurrent", skip_serializing_if = "Option::is_none")]
    pub bus_current: Option<f32>,
    #[serde(rename = "@HasIndividualAddress")]
    pub has_individual_address: bool,
    /// Whether this hardware is capable of carrying an application program.
    /// An individual hardware-to-program relation may still bind none.
    #[serde(rename = "@HasApplicationProgram")]
    pub has_application_program: bool,
    /// Whether this hardware is capable of carrying a second application
    /// program. An individual hardware-to-program relation may still bind
    /// fewer programs. The KNX schema defaults an omitted attribute to `false`.
    #[serde(rename = "@HasApplicationProgram2", default, skip_serializing_if = "is_false")]
    pub has_application_program_2: bool,
    #[serde(rename = "@IsIPEnabled", skip_serializing_if = "Option::is_none")]
    pub is_ip_enabled: Option<bool>,
    /// `Hardware/@IsRFRetransmitter` — whether this RF device acts as a
    /// retransmitter (repeater) on the KNX-RF medium. Registration-relevant.
    #[serde(rename = "@IsRFRetransmitter", skip_serializing_if = "Option::is_none")]
    pub is_rf_retransmitter: Option<bool>,
    /// `Hardware/@IsPowerLineRepeater` — whether this PL110 device repeats
    /// telegrams in its domain. Registration-relevant.
    #[serde(rename = "@IsPowerLineRepeater", skip_serializing_if = "Option::is_none")]
    pub is_power_line_repeater: Option<bool>,
    /// `Hardware/@IsCoupler` — whether the device is a coupler. The KNX
    /// schema defaults an omitted attribute to `false`.
    #[serde(rename = "@IsCoupler", default, skip_serializing_if = "is_false")]
    pub is_coupler: bool,
    /// `Hardware/@RFRxCapabilities` — RF receive capability class
    /// (`Ready` / `ReadyFast` / `Slow`). Registration-relevant.
    #[serde(rename = "@RFRxCapabilities", skip_serializing_if = "Option::is_none")]
    pub rf_rx_capabilities: Option<String>,
    /// `Hardware/@RFTxCapabilities` — RF transmit capability class
    /// (`Ready` / `ReadyFast` / `ReadyFastSlow`). Registration-relevant.
    #[serde(rename = "@RFTxCapabilities", skip_serializing_if = "Option::is_none")]
    pub rf_tx_capabilities: Option<String>,
    /// Both containers are optional in the schema, but neither may be empty:
    /// a product export leaves out the relations its project does not use,
    /// and hardware without a program has none to begin with.
    #[serde(rename = "Products", default, skip_serializing_if = "Products::is_empty")]
    pub products: Products,
    #[serde(rename = "Hardware2Programs", default, skip_serializing_if = "Hardware2Programs::is_empty")]
    pub hardware2programs: Hardware2Programs,
}

impl Default for Hardware {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            serial_number: String::new(),
            version_number: 1,
            bus_current: None,
            has_individual_address: true,
            has_application_program: true,
            has_application_program_2: false,
            is_ip_enabled: None,
            is_rf_retransmitter: None,
            is_power_line_repeater: None,
            is_coupler: false,
            rf_rx_capabilities: None,
            rf_tx_capabilities: None,
            products: Products::default(),
            hardware2programs: Hardware2Programs::default(),
        }
    }
}

/// Container for Product elements.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Products {
    #[serde(rename = "Product", default)]
    pub products: Vec<Product>,
}

impl Products {
    pub fn is_empty(&self) -> bool {
        self.products.is_empty()
    }
}

/// Product definition within Hardware.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Product {
    #[serde(rename = "@Id")]
    pub id: String,
    #[serde(rename = "@Text")]
    pub text: String,
    #[serde(rename = "@OrderNumber")]
    pub order_number: String,
    #[serde(rename = "@IsRailMounted")]
    pub is_rail_mounted: bool,
    #[serde(rename = "@VisibleDescription", skip_serializing_if = "Option::is_none")]
    pub visible_description: Option<String>,
    /// Optional in the KNX schema (only `ApplicationProgram` requires it);
    /// older and converted products omit it. Empty means "not declared".
    #[serde(rename = "@DefaultLanguage", default)]
    pub default_language: String,
}

impl Default for Product {
    fn default() -> Self {
        Self {
            id: String::new(),
            text: String::new(),
            order_number: String::new(),
            is_rail_mounted: false,
            visible_description: None,
            default_language: "en-US".to_string(),
        }
    }
}

/// Container for Hardware2Program elements.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Hardware2Programs {
    #[serde(rename = "Hardware2Program", default)]
    pub hardware2programs: Vec<Hardware2Program>,
}

impl Hardware2Programs {
    pub fn is_empty(&self) -> bool {
        self.hardware2programs.is_empty()
    }
}

/// Links Hardware to ApplicationProgram.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hardware2Program {
    #[serde(rename = "@Id")]
    pub id: String,
    /// The schema makes this IDREFS attribute optional. Do not invent `MT-0`
    /// while reading an older package: an empty value preserves the absence
    /// so relation/application validation can apply the applicable schema rule.
    #[serde(rename = "@MediumTypes", default)]
    pub medium_types: String,
    /// What the device can do as a coupler: a space-separated list of
    /// capability names, absent for most products. See
    /// [`CouplerCapability::parse_list`].
    #[serde(rename = "@CouplerCapabilities", default, skip_serializing_if = "String::is_empty")]
    pub coupler_capabilities: String,
    /// `Hardware2Program/@RFRxCapabilities`: how the device receives on RF
    /// (`Ready`, `ReadyFast`, `Slow`). Schema 20 writes it on the hardware
    /// ([`Hardware::rf_rx_capabilities`]), later schemas on each relation.
    #[serde(rename = "@RFRxCapabilities", default, skip_serializing_if = "Option::is_none")]
    pub rf_rx_capabilities: Option<String>,
    /// `Hardware2Program/@RFTxCapabilities`: how the device sends on RF
    /// (`Ready`, `ReadyFast`, `ReadyFastSlow`).
    #[serde(rename = "@RFTxCapabilities", default, skip_serializing_if = "Option::is_none")]
    pub rf_tx_capabilities: Option<String>,
    /// Ordered application-program references. The first reference is AP1 and
    /// an optional second reference is AP2. The relation decides, not
    /// `Hardware/@HasApplicationProgram2`: catalogue hardware binds a second
    /// application with that flag false, and hardware with the flag set need
    /// not carry two references in every relation.
    ///
    /// This remains a `Vec` at the schema boundary so malformed documents do
    /// not silently lose a third reference. Use
    /// [`HardwareKnx::resolve_application_program_pairing`] to enforce the
    /// schema's zero-to-two reference contract and the hardware capabilities.
    #[serde(rename = "ApplicationProgramRef", default)]
    pub application_program_refs: Vec<ApplicationProgramRef>,
    /// What a device of this relation holds when it leaves the factory, as
    /// written (base64 of a compressed image). See [`FactoryImage`].
    #[serde(rename = "@LoadedImage", default, skip_serializing_if = "Option::is_none")]
    pub loaded_image: Option<String>,
    /// The checksums a device reports while it still holds
    /// [`Self::loaded_image`], as written (base64).
    #[serde(rename = "@CheckSums", default, skip_serializing_if = "Option::is_none")]
    pub check_sums: Option<String>,
}

impl Default for Hardware2Program {
    fn default() -> Self {
        Self {
            id: String::new(),
            medium_types: "MT-0".to_string(),
            coupler_capabilities: String::new(),
            rf_rx_capabilities: None,
            rf_tx_capabilities: None,
            application_program_refs: vec![ApplicationProgramRef::default()],
            loaded_image: None,
            check_sums: None,
        }
    }
}

/// One thing a `Hardware2Program` says its device can do as a coupler.
///
/// A download shapes a coupler's load procedure by these: a segment coupler
/// and a security proxy each have a second router object to load.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CouplerCapability {
    RfReady,
    RfMultiFast,
    RfMultiSlow,
    SecurityProxy,
    SegmentCoupler,
}

impl CouplerCapability {
    /// Read `Hardware2Program/@CouplerCapabilities`.
    ///
    /// A name this list does not know is skipped: a later schema may add
    /// capabilities, and none of them can change what the known ones mean.
    pub fn parse_list(list: &str) -> Vec<Self> {
        let mut capabilities: Vec<_> = list
            .split_whitespace()
            .filter_map(|name| match name {
                "RfReady" => Some(Self::RfReady),
                "RfMultiFast" => Some(Self::RfMultiFast),
                "RfMultiSlow" => Some(Self::RfMultiSlow),
                "SecurityProxy" => Some(Self::SecurityProxy),
                "SegmentCoupler" => Some(Self::SegmentCoupler),
                _ => None,
            })
            .collect();

        // The order of the names carries nothing; a set compares equal
        // however the product wrote it.
        capabilities.sort();
        capabilities.dedup();

        capabilities
    }
}

/// Reference to an ApplicationProgram.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplicationProgramRef {
    #[serde(rename = "@RefId")]
    pub ref_id: String,
}

fn is_false(value: &bool) -> bool {
    !*value
}

// ============================================================================
// AP1/AP2 Hardware Relation Resolution
// ============================================================================

/// The second application-program declaration in a hardware relation.
///
/// `Absent` is authoritative: it means the matching `Hardware2Program`
/// relation binds AP1 only. This is independent of the hardware's AP2
/// capability. Callers use `None` from
/// [`HardwareKnx::resolve_application_program_pairing`] for the distinct case
/// where no matching relation was available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardwareApplicationProgram2 {
    Absent,
    Present { application_program_id: String },
}

/// What a device holds when it leaves the factory, as a hardware relation
/// writes it.
///
/// A download that returns a device to its factory data need not send what
/// the device then holds again, and builds its properties and tables on
/// top of this content instead of on zeros.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactoryImage {
    /// `Hardware2Program/@LoadedImage`: base64 of the compressed image.
    pub loaded_image: String,
    /// `Hardware2Program/@CheckSums`: base64 of the checksums a device
    /// reports while it holds the image. A relation may write none.
    pub check_sums: Option<String>,
}

// ================================================================================
// What hardware is as an RF device
// ================================================================================

/// How hardware receives on RF (`RFRxCapabilities`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum RfReception {
    /// RF Ready frames only.
    Ready,
    /// RF Ready frames and the fast frames of RF Multi.
    ReadyFast,
    /// The slow frames of RF Multi only, while it runs: a tool asks such
    /// a device to receive fast before it talks to it.
    Slow,
}

/// How hardware sends on RF (`RFTxCapabilities`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum RfTransmission {
    Ready,
    /// Written by schemas 20 and 21 only.
    ReadyFast,
    ReadyFastSlow,
}

/// What a relation's hardware is as an RF device.
///
/// The two capabilities are the relation's since schema 21 and the
/// hardware's in schema 20; no document writes both. Hardware of any
/// medium may name them, and most hardware names none.
// TODO: schemas before 20 say it as `Hardware/@RFDeviceMode` and
// `@RuntimeUnidirectional`. No known product sets the first, so such
// hardware reads as naming no capability.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
pub struct RfCapabilities {
    pub receives: Option<RfReception>,
    pub sends: Option<RfTransmission>,
    /// The relation's first program is an RF Multi program: some hardware
    /// of the document uses it, as first or second program, and receives
    /// or sends other than `Ready`. It is a fact of the program, so two
    /// relations of one program agree on it whatever their own hardware
    /// says.
    pub multi_program: bool,
    /// The hardware is a coupler (`Hardware/@IsCoupler`). A coupler on RF
    /// is searched for and loaded as a coupler, not as an end device whose
    /// way is switched to the frames it hears.
    pub coupler: bool,
}

impl RfCapabilities {
    /// What `relation` of `hardware` names, without the program's fact.
    ///
    /// Both attributes are closed enumerations of the schema, so a name
    /// other than theirs is read as an absent attribute.
    fn named(hardware: &Hardware, relation: &Hardware2Program) -> Self {
        let receives = relation.rf_rx_capabilities.as_deref().or(hardware.rf_rx_capabilities.as_deref());
        let sends = relation.rf_tx_capabilities.as_deref().or(hardware.rf_tx_capabilities.as_deref());

        Self {
            receives: receives.and_then(|name| match name {
                "Ready" => Some(RfReception::Ready),
                "ReadyFast" => Some(RfReception::ReadyFast),
                "Slow" => Some(RfReception::Slow),
                _ => None,
            }),
            sends: sends.and_then(|name| match name {
                "Ready" => Some(RfTransmission::Ready),
                "ReadyFast" => Some(RfTransmission::ReadyFast),
                "ReadyFastSlow" => Some(RfTransmission::ReadyFastSlow),
                _ => None,
            }),
            multi_program: false,
            coupler: hardware.is_coupler,
        }
    }

    /// The hardware receives the slow frames of RF Multi only.
    pub fn receives_slowly(&self) -> bool {
        self.receives == Some(RfReception::Slow)
    }

    /// The hardware is an RF Multi device: it names a capability and does
    /// not send `Ready`.
    ///
    /// This is the device's own fact, where [`Self::multi_program`] is
    /// its program's. They differ for hardware that receives other than
    /// `Ready` and sends `Ready`.
    pub fn is_multi_device(&self) -> bool {
        (self.receives.is_some() || self.sends.is_some()) && self.sends != Some(RfTransmission::Ready)
    }

    /// The hardware makes every program it uses an RF Multi program.
    fn makes_multi_program(&self) -> bool {
        self.receives.is_some_and(|receives| receives != RfReception::Ready)
            || self.sends.is_some_and(|sends| sends != RfTransmission::Ready)
    }
}

/// One validated, ordered `Hardware2Program` AP1/AP2 relation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareApplicationProgramPairing {
    pub hardware_id: String,
    pub hardware2program_id: String,
    pub application_program_id: String,
    pub application_program_2: HardwareApplicationProgram2,
    /// `Hardware/@HasIndividualAddress`. Hardware without one (passive power
    /// supplies, chokes) cannot be addressed on the bus at all.
    pub has_individual_address: bool,
    /// `Hardware/@IsPowerLineRepeater`, absent read as `false`.
    pub is_power_line_repeater: bool,
    /// `Hardware/@IsRFRetransmitter`, absent read as `false`: the hardware
    /// can retransmit RF frames. Whether a device does is its project's
    /// to say.
    pub is_rf_retransmitter: bool,
    /// `Hardware/@IsIPEnabled`, absent read as `false`: the hardware has an
    /// IP side. A tool manages an IP configuration only for hardware that
    /// says so, whatever the mask of its program.
    pub is_ip_enabled: bool,
    /// What the hardware is as an RF device.
    pub rf: RfCapabilities,
    /// `Hardware2Program/@CouplerCapabilities`, absent read as none.
    pub coupler_capabilities: Vec<CouplerCapability>,
    /// The factory image of the bound programs. It need not be this
    /// relation's own: see [`HardwareKnx::factory_image`].
    pub factory_image: Option<FactoryImage>,
}

/// Contradictions in the AP1/AP2 metadata owned by `Hardware.xml`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HardwareApplicationProgramError {
    #[error(
        "application program {application_program_id:?} belongs to manufacturer {expected:?}, but Hardware.xml belongs to {actual:?}"
    )]
    ManufacturerMismatch { application_program_id: String, expected: String, actual: String },
    #[error(
        "application-program XML schema {application_namespace:?} conflicts with Hardware.xml schema {hardware_namespace:?}"
    )]
    SchemaConflict { application_namespace: String, hardware_namespace: String },
    #[error(
        "hardware {hardware_id:?} relation {hardware2program_id:?} contains {count} application-program references; expected at most two"
    )]
    InvalidReferenceCount { hardware_id: String, hardware2program_id: String, count: usize },
    #[error(
        "application program {application_program_id:?} is the second reference of hardware {hardware_id:?} relation {hardware2program_id:?}, not its AP1 reference"
    )]
    SelectedProgramIsApplicationProgram2 {
        application_program_id: String,
        hardware_id: String,
        hardware2program_id: String,
    },
    #[error(
        "application program {application_program_id:?} matches {count} hardware relations; select one unambiguously"
    )]
    AmbiguousRelation { application_program_id: String, count: usize },
    #[error(
        "application program {application_program_id:?} has ProgramType={actual:?}; an AP1 hardware reference requires ProgramType=\"ApplicationProgram\""
    )]
    InvalidPrimaryProgramType { application_program_id: String, actual: String },
}

impl Hardware {
    /// Validate the capabilities required by one relation, independently of
    /// archive completeness, catalogue selection and registration policy.
    pub(crate) fn validate_application_program_relation(
        &self,
        relation: &Hardware2Program,
    ) -> Result<(), HardwareApplicationProgramError> {
        let count = relation.application_program_refs.len();
        if count > 2 {
            return Err(HardwareApplicationProgramError::InvalidReferenceCount {
                hardware_id: self.id.clone(),
                hardware2program_id: relation.id.clone(),
                count,
            });
        }

        // Capabilities permit bindings but do not require them: hardware-only
        // catalogue entries legitimately bind no application at all.
        //
        // The converse is not checked either. Catalogue products such as
        // M-00B6_H-00000014-1 and the M-007C RF USB interface declare
        // `HasApplicationProgram="false"` yet bind an application, and
        // M-0002_H-6108.2F06.2DBS.2D500-0-O0007 declares
        // `HasApplicationProgram2="false"` yet binds a second one. ETS imports
        // and programs them: its catalogue-item hardware view derives both
        // flags from the relation (`Hardware2ProgramId.ApplicationProgramId`
        // and `ApplicationProgram2Id != null`) rather than from the
        // attributes. The relation therefore wins.
        Ok(())
    }
}

impl HardwareKnx {
    /// Enumerate exact catalogue chains without choosing a caller's policy for
    /// missing or ambiguous metadata. Keeping all candidates lets strict
    /// package indexing detect duplicate selectors instead of taking the first.
    #[cfg(feature = "archives")]
    pub(crate) fn product_relations<'a>(
        &'a self,
        product_id: &'a str,
        hardware2program_id: &'a str,
    ) -> impl Iterator<Item = (&'a Hardware, &'a Product, &'a Hardware2Program)> {
        self.manufacturer_data.manufacturer.hardware.hardware.iter().flat_map(move |hardware| {
            hardware.products.products.iter().filter(move |product| product.id == product_id).flat_map(move |product| {
                hardware
                    .hardware2programs
                    .hardware2programs
                    .iter()
                    .filter(move |relation| relation.id == hardware2program_id)
                    .map(move |relation| (hardware, product, relation))
            })
        })
    }

    /// Prove that a sibling hardware document uses the selected application
    /// document's schema. Namespace-free converted applications cannot provide
    /// this proof, so only that explicit unknown case bypasses the comparison.
    pub fn validate_application_schema(
        &self,
        application_namespace: &str,
    ) -> Result<(), HardwareApplicationProgramError> {
        if application_namespace.is_empty()
            || application_namespace.trim_end_matches('/') == self.xmlns.trim_end_matches('/')
        {
            return Ok(());
        }

        Err(HardwareApplicationProgramError::SchemaConflict {
            application_namespace: application_namespace.to_owned(),
            hardware_namespace: self.xmlns.clone(),
        })
    }

    /// The factory image of a device running `application_program_id` and,
    /// where a relation binds one, `application_program_2_id`.
    ///
    /// A factory image belongs to the programs, not to one piece of
    /// hardware: it is that of the first relation in the document which
    /// binds the same programs and writes an image at all. The relation a
    /// product selection names may write none and still has one.
    pub fn factory_image(
        &self,
        application_program_id: &str,
        application_program_2_id: Option<&str>,
    ) -> Option<FactoryImage> {
        self.manufacturer_data
            .manufacturer
            .hardware
            .hardware
            .iter()
            .flat_map(|hardware| &hardware.hardware2programs.hardware2programs)
            .filter(|relation| {
                let mut bound = relation.application_program_refs.iter().map(|reference| reference.ref_id.as_str());
                bound.next() == Some(application_program_id) && bound.next() == application_program_2_id
            })
            .find_map(|relation| {
                let loaded_image = relation.loaded_image.as_ref().filter(|image| !image.is_empty())?;
                Some(FactoryImage { loaded_image: loaded_image.clone(), check_sums: relation.check_sums.clone() })
            })
    }

    /// The hardware with this ID, where the document has it.
    pub fn hardware(&self, hardware_id: &str) -> Option<&Hardware> {
        self.manufacturer_data.manufacturer.hardware.hardware.iter().find(|hardware| hardware.id == hardware_id)
    }

    /// What `relation` of `hardware` is as an RF device, with whether
    /// `application_program_id` is an RF Multi program of this document.
    pub(crate) fn rf_capabilities(
        &self,
        hardware: &Hardware,
        relation: &Hardware2Program,
        application_program_id: &str,
    ) -> RfCapabilities {
        let multi_program = self.manufacturer_data.manufacturer.hardware.hardware.iter().any(|hardware| {
            hardware.hardware2programs.hardware2programs.iter().any(|relation| {
                relation.application_program_refs.iter().any(|program| program.ref_id == application_program_id)
                    && RfCapabilities::named(hardware, relation).makes_multi_program()
            })
        });

        RfCapabilities { multi_program, ..RfCapabilities::named(hardware, relation) }
    }

    /// Resolve one selected AP1 through the ordered references in
    /// `Hardware.xml`.
    ///
    /// `Ok(None)` means this document contains no relation for the selected
    /// AP1. `Some(...Absent)` and `Some(...Present { .. })` are authoritative.
    /// Supplying `program_type` also proves that the selected first reference
    /// is an ordinary `ApplicationProgram`; pass `None` when only the hardware
    /// document is available.
    pub fn resolve_application_program_pairing(
        &self,
        application_program_id: &str,
        program_type: Option<&str>,
    ) -> Result<Option<HardwareApplicationProgramPairing>, HardwareApplicationProgramError> {
        self.resolve_pairing_from_relations(
            application_program_id,
            program_type,
            self.manufacturer_data.manufacturer.hardware.hardware.iter().flat_map(|hardware| {
                hardware.hardware2programs.hardware2programs.iter().map(move |relation| (hardware, relation))
            }),
        )
    }

    fn resolve_pairing_from_relations<'a>(
        &'a self,
        application_program_id: &str,
        program_type: Option<&str>,
        relations: impl IntoIterator<Item = (&'a Hardware, &'a Hardware2Program)>,
    ) -> Result<Option<HardwareApplicationProgramPairing>, HardwareApplicationProgramError> {
        if let Some((expected, _)) = application_program_id.split_once("_A-") {
            let actual = &self.manufacturer_data.manufacturer.ref_id;
            if actual != expected {
                return Err(HardwareApplicationProgramError::ManufacturerMismatch {
                    application_program_id: application_program_id.to_owned(),
                    expected: expected.to_owned(),
                    actual: actual.clone(),
                });
            }
        }

        let mut matches = Vec::new();
        let mut secondary_match = None;

        for (hardware, relation) in relations {
            hardware.validate_application_program_relation(relation)?;

            let [primary, rest @ ..] = relation.application_program_refs.as_slice() else {
                continue;
            };

            if primary.ref_id == application_program_id {
                let application_program_2 = match rest {
                    [] => HardwareApplicationProgram2::Absent,
                    [secondary] => {
                        HardwareApplicationProgram2::Present { application_program_id: secondary.ref_id.clone() }
                    }
                    _ => unreachable!("more than two references return above"),
                };

                matches.push(HardwareApplicationProgramPairing {
                    hardware_id: hardware.id.clone(),
                    hardware2program_id: relation.id.clone(),
                    application_program_id: primary.ref_id.clone(),
                    application_program_2,
                    has_individual_address: hardware.has_individual_address,
                    is_power_line_repeater: hardware.is_power_line_repeater.unwrap_or(false),
                    is_rf_retransmitter: hardware.is_rf_retransmitter.unwrap_or(false),
                    is_ip_enabled: hardware.is_ip_enabled.unwrap_or(false),
                    rf: self.rf_capabilities(hardware, relation, application_program_id),
                    coupler_capabilities: CouplerCapability::parse_list(&relation.coupler_capabilities),
                    factory_image: None,
                });
            } else if rest.iter().any(|reference| reference.ref_id == application_program_id) {
                secondary_match = Some((hardware.id.clone(), relation.id.clone()));
            }
        }

        let pairing = match matches.len() {
            0 => {
                if let Some((hardware_id, hardware2program_id)) = secondary_match {
                    return Err(HardwareApplicationProgramError::SelectedProgramIsApplicationProgram2 {
                        application_program_id: application_program_id.to_owned(),
                        hardware_id,
                        hardware2program_id,
                    });
                }

                return Ok(None);
            }
            1 => {
                let mut pairing = matches.pop().expect("one matching relation remains");

                let second = match &pairing.application_program_2 {
                    HardwareApplicationProgram2::Present { application_program_id } => Some(application_program_id),
                    HardwareApplicationProgram2::Absent => None,
                };

                pairing.factory_image = self.factory_image(application_program_id, second.map(String::as_str));

                pairing
            }
            count => {
                return Err(HardwareApplicationProgramError::AmbiguousRelation {
                    application_program_id: application_program_id.to_owned(),
                    count,
                });
            }
        };

        if let Some(actual) = program_type
            && actual != "ApplicationProgram"
        {
            return Err(HardwareApplicationProgramError::InvalidPrimaryProgramType {
                application_program_id: application_program_id.to_owned(),
                actual: actual.to_owned(),
            });
        }

        Ok(Some(pairing))
    }

    /// Resolve AP1/AP2 through one catalogue-selected hardware relation.
    ///
    /// This is the precise archive path: `CatalogItem` already names the
    /// `Hardware2Program`, so another relation for the same AP1 must not make
    /// selection ambiguous. `None` means either exact ID does not exist or the
    /// selected relation does not name this program. Selecting its AP2 returns
    /// an error, just as unscoped resolution does.
    pub fn resolve_application_program_pairing_in_relation(
        &self,
        hardware_id: &str,
        hardware2program_id: &str,
        application_program_id: &str,
        program_type: Option<&str>,
    ) -> Result<Option<HardwareApplicationProgramPairing>, HardwareApplicationProgramError> {
        let mut relations = self
            .manufacturer_data
            .manufacturer
            .hardware
            .hardware
            .iter()
            .filter(|hardware| hardware.id == hardware_id)
            .flat_map(|hardware| {
                hardware
                    .hardware2programs
                    .hardware2programs
                    .iter()
                    .filter(move |relation| relation.id == hardware2program_id)
                    .map(move |relation| (hardware, relation))
            })
            .peekable();
        if relations.peek().is_none() {
            return Ok(None);
        }

        self.resolve_pairing_from_relations(application_program_id, program_type, relations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = r#"xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" CreatedBy="test" ToolVersion="1" xmlns="http://knx.org/xml/project/23""#;
    const AP1: &str = "M-00FA_A-0001-01-0000";
    const AP2: &str = "M-00FA_A-0002-01-0000";

    fn hardware(has_ap2: Option<bool>, refs: &[&str]) -> HardwareKnx {
        hardware_with_application_program(true, has_ap2, refs)
    }

    fn hardware_with_application_program(
        has_application_program: bool,
        has_ap2: Option<bool>,
        refs: &[&str],
    ) -> HardwareKnx {
        let has_ap2 = has_ap2.map(|value| format!(r#" HasApplicationProgram2="{value}""#)).unwrap_or_default();
        let refs = refs.iter().map(|id| format!(r#"<ApplicationProgramRef RefId="{id}"/>"#)).collect::<String>();
        let xml = format!(
            r#"<KNX {ROOT}><ManufacturerData><Manufacturer RefId="M-00FA"><Hardware><Hardware Id="M-00FA_H-1" Name="Hardware" SerialNumber="1" VersionNumber="1" HasIndividualAddress="true" HasApplicationProgram="{has_application_program}"{has_ap2}><Products><Product Id="M-00FA_H-1_P-1" Text="Fixture" OrderNumber="F-1" IsRailMounted="false" DefaultLanguage="en-US"/></Products><Hardware2Programs><Hardware2Program Id="M-00FA_H-1_HP-1" MediumTypes="MT-0">{refs}</Hardware2Program></Hardware2Programs></Hardware></Hardware></Manufacturer></ManufacturerData></KNX>"#
        );
        crate::xml::from_str(&xml).expect("hardware fixture parses")
    }

    #[test]
    fn the_pairing_reports_whether_the_hardware_has_an_individual_address() {
        // PS640 power supplies declare `HasIndividualAddress="false"`.
        let mut document = hardware(None, &[AP1]);
        for has_individual_address in [true, false] {
            document.manufacturer_data.manufacturer.hardware.hardware[0].has_individual_address =
                has_individual_address;
            let pairing = document
                .resolve_application_program_pairing(AP1, None)
                .expect("relation is valid")
                .expect("AP1 is paired");
            assert_eq!(pairing.has_individual_address, has_individual_address);
        }
    }

    #[test]
    fn exact_relation_ignores_unselected_metadata_but_validates_its_own_binding() {
        let mut document = hardware(Some(true), &[AP1, AP2]);
        let hardware = &mut document.manufacturer_data.manufacturer.hardware.hardware[0];
        let mut unrelated = hardware.hardware2programs.hardware2programs[0].clone();
        unrelated.id = "M-00FA_H-1_HP-OTHER".to_owned();
        unrelated.application_program_refs.push(unrelated.application_program_refs[0].clone());
        hardware.hardware2programs.hardware2programs.push(unrelated);

        assert!(matches!(
            document.resolve_application_program_pairing(AP1, None),
            Err(HardwareApplicationProgramError::InvalidReferenceCount { count: 3, .. })
        ));
        let selected = document
            .resolve_application_program_pairing_in_relation(
                "M-00FA_H-1",
                "M-00FA_H-1_HP-1",
                AP1,
                Some("ApplicationProgram"),
            )
            .expect("unselected malformed relation is outside the selection")
            .expect("selected AP1 exists");
        assert_eq!(selected.application_program_2, HardwareApplicationProgram2::Present {
            application_program_id: AP2.to_owned(),
        });
        assert!(matches!(
            document.resolve_application_program_pairing_in_relation("M-00FA_H-1", "M-00FA_H-1_HP-1", AP2, None,),
            Err(HardwareApplicationProgramError::SelectedProgramIsApplicationProgram2 { .. })
        ));
        assert_eq!(
            document.resolve_application_program_pairing_in_relation("M-00FA_H-1", "missing", AP1, None,),
            Ok(None)
        );

        // The relation, not the hardware attribute, decides that AP2 exists.
        document.manufacturer_data.manufacturer.hardware.hardware[0].has_application_program_2 = false;
        let without_flag = document
            .resolve_application_program_pairing_in_relation("M-00FA_H-1", "M-00FA_H-1_HP-1", AP1, None)
            .expect("the relation outranks the AP2 attribute")
            .expect("selected AP1 exists");
        assert_eq!(without_flag.application_program_2, HardwareApplicationProgram2::Present {
            application_program_id: AP2.to_owned(),
        });
    }

    #[test]
    fn omitted_application_program_2_flag_defaults_to_false() {
        let hardware = hardware(None, &[AP1]);

        assert!(!hardware.manufacturer_data.manufacturer.hardware.hardware[0].has_application_program_2);
        let pairing = hardware
            .resolve_application_program_pairing(AP1, Some("ApplicationProgram"))
            .expect("relation is valid")
            .expect("AP1 relation exists");
        assert_eq!(pairing.application_program_2, HardwareApplicationProgram2::Absent);
    }

    #[test]
    fn omitted_medium_types_remains_absent() {
        let xml = format!(
            r#"<KNX {ROOT}><ManufacturerData><Manufacturer RefId="M-00FA"><Hardware><Hardware Id="M-00FA_H-1" Name="Hardware" SerialNumber="1" VersionNumber="1" HasIndividualAddress="true" HasApplicationProgram="true"><Products><Product Id="M-00FA_H-1_P-1" Text="Fixture" OrderNumber="F-1" IsRailMounted="false" DefaultLanguage="en-US"/></Products><Hardware2Programs><Hardware2Program Id="M-00FA_H-1_HP-1"><ApplicationProgramRef RefId="{AP1}"/></Hardware2Program></Hardware2Programs></Hardware></Hardware></Manufacturer></ManufacturerData></KNX>"#
        );

        let hardware: HardwareKnx = crate::xml::from_str(&xml).expect("hardware without MediumTypes parses");
        let relation =
            &hardware.manufacturer_data.manufacturer.hardware.hardware[0].hardware2programs.hardware2programs[0];
        assert!(relation.medium_types.is_empty());
    }

    #[test]
    fn retains_and_resolves_the_ordered_second_reference() {
        let hardware = hardware(Some(true), &[AP1, AP2]);
        let relation =
            &hardware.manufacturer_data.manufacturer.hardware.hardware[0].hardware2programs.hardware2programs[0];

        assert_eq!(relation.application_program_refs.len(), 2);
        let pairing = hardware
            .resolve_application_program_pairing(AP1, Some("ApplicationProgram"))
            .expect("relation is valid")
            .expect("AP1 relation exists");
        assert_eq!(pairing.application_program_2, HardwareApplicationProgram2::Present {
            application_program_id: AP2.to_owned()
        });
    }

    #[test]
    fn a_second_reference_binds_ap2_without_the_hardware_capability() {
        let pairing = hardware(None, &[AP1, AP2])
            .resolve_application_program_pairing(AP1, None)
            .expect("the relation outranks HasApplicationProgram2")
            .expect("AP1 relation exists");
        assert_eq!(pairing.application_program_2, HardwareApplicationProgram2::Present {
            application_program_id: AP2.to_owned()
        });
    }

    #[test]
    fn application_program_capabilities_do_not_require_relation_bindings() {
        let ap1_capable = hardware(None, &[]);
        assert_eq!(ap1_capable.resolve_application_program_pairing(AP1, None), Ok(None));

        let ap2_capable_without_binding = hardware(Some(true), &[]);
        assert_eq!(ap2_capable_without_binding.resolve_application_program_pairing(AP1, None), Ok(None));

        let ap2_capable_with_ap1_only = hardware(Some(true), &[AP1]);
        let pairing = ap2_capable_with_ap1_only
            .resolve_application_program_pairing(AP1, None)
            .expect("AP2 capability permits an AP1-only relation")
            .expect("the AP1 binding is present");
        assert_eq!(pairing.application_program_2, HardwareApplicationProgram2::Absent);
    }

    #[test]
    fn skips_hardware_relations_which_declare_no_application_program() {
        let mut document = hardware_with_application_program(false, None, &[]);
        assert_eq!(document.resolve_application_program_pairing(AP1, Some("ApplicationProgram")), Ok(None));

        let mut downloadable = hardware(None, &[AP1])
            .manufacturer_data
            .manufacturer
            .hardware
            .hardware
            .pop()
            .expect("one downloadable hardware fixture");
        downloadable.id = "M-00FA_H-2".to_owned();
        downloadable.hardware2programs.hardware2programs[0].id = "M-00FA_H-2_HP-1".to_owned();
        document.manufacturer_data.manufacturer.hardware.hardware.push(downloadable);

        let pairing = document
            .resolve_application_program_pairing(AP1, Some("ApplicationProgram"))
            .expect("both relations are internally consistent")
            .expect("the downloadable AP1 relation is found");
        assert_eq!(pairing.hardware_id, "M-00FA_H-2");
    }

    #[test]
    fn a_bound_application_wins_over_a_false_capability_flag() {
        // ETS derives the capability from the relation, so catalogue products
        // that bind an application despite the flag remain programmable.
        let pairing = hardware_with_application_program(false, None, &[AP1])
            .resolve_application_program_pairing(AP1, None)
            .expect("the relation is authoritative for AP1")
            .expect("the AP1 binding is present");
        assert_eq!(pairing.application_program_id, AP1);
        assert_eq!(pairing.application_program_2, HardwareApplicationProgram2::Absent);
    }

    #[test]
    fn rejects_a_secondary_selection_and_an_invalid_primary_program_type() {
        let hardware = hardware(Some(true), &[AP1, AP2]);
        assert!(matches!(
            hardware.resolve_application_program_pairing(AP2, None),
            Err(HardwareApplicationProgramError::SelectedProgramIsApplicationProgram2 { .. })
        ));
        assert!(matches!(
            hardware.resolve_application_program_pairing(AP1, Some("PeiProgram")),
            Err(HardwareApplicationProgramError::InvalidPrimaryProgramType { .. })
        ));
    }

    #[test]
    fn rejects_ambiguous_first_reference_relations() {
        let mut hardware = hardware(None, &[AP1]);
        let element = &mut hardware.manufacturer_data.manufacturer.hardware.hardware[0];
        let mut duplicate = element.hardware2programs.hardware2programs[0].clone();
        duplicate.id = "M-00FA_H-1_HP-2".to_owned();
        element.hardware2programs.hardware2programs.push(duplicate);

        assert!(matches!(
            hardware.resolve_application_program_pairing(AP1, Some("ApplicationProgram")),
            Err(HardwareApplicationProgramError::AmbiguousRelation { count: 2, .. })
        ));
    }

    #[test]
    fn the_factory_image_is_that_of_the_first_relation_binding_the_same_programs() {
        let relation = |id: &str, refs: &[&str], image: &str| {
            let refs = refs.iter().map(|id| format!(r#"<ApplicationProgramRef RefId="{id}"/>"#)).collect::<String>();
            format!(r#"<Hardware2Program Id="{id}" MediumTypes="MT-0"{image}>{refs}</Hardware2Program>"#)
        };
        let hardware = |id: &str, relations: String| {
            format!(
                r#"<Hardware Id="{id}" Name="Hardware" SerialNumber="1" VersionNumber="1" HasIndividualAddress="true" HasApplicationProgram="true"><Products><Product Id="{id}_P-1" Text="Fixture" OrderNumber="F-1" IsRailMounted="false" DefaultLanguage="en-US"/></Products><Hardware2Programs>{relations}</Hardware2Programs></Hardware>"#
            )
        };
        let xml = format!(
            r#"<KNX {ROOT}><ManufacturerData><Manufacturer RefId="M-00FA"><Hardware>{}{}</Hardware></Manufacturer></ManufacturerData></KNX>"#,
            // The first hardware binds the program and writes no image, or
            // an empty one.
            hardware(
                "M-00FA_H-1",
                relation("M-00FA_H-1_HP-1", &[AP1], "") + &relation("M-00FA_H-1_HP-2", &[AP1], r#" LoadedImage="""#)
            ),
            // The second writes one for the program with a second program,
            // then two for the program alone.
            hardware(
                "M-00FA_H-2",
                relation("M-00FA_H-2_HP-1", &[AP1, AP2], r#" LoadedImage="BOTH""#)
                    + &relation("M-00FA_H-2_HP-2", &[AP1], r#" LoadedImage="FIRST" CheckSums="SUMS""#)
                    + &relation("M-00FA_H-2_HP-3", &[AP1], r#" LoadedImage="LATER""#)
            ),
        );
        let document: HardwareKnx = crate::xml::from_str(&xml).expect("hardware fixture parses");

        let alone = FactoryImage { loaded_image: "FIRST".into(), check_sums: Some("SUMS".into()) };
        assert_eq!(document.factory_image(AP1, None), Some(alone.clone()));
        assert_eq!(
            document.factory_image(AP1, Some(AP2)),
            Some(FactoryImage { loaded_image: "BOTH".into(), check_sums: None })
        );
        assert_eq!(document.factory_image(AP2, None), None);

        // A relation that writes no image of its own still has the one of
        // its programs.
        let selected = document
            .resolve_application_program_pairing_in_relation("M-00FA_H-1", "M-00FA_H-1_HP-1", AP1, None)
            .expect("the relation resolves")
            .expect("the relation binds the program");

        assert_eq!(selected.factory_image, Some(alone));
    }

    #[test]
    fn the_pairing_reports_hardware_that_can_retransmit_rf_frames() {
        for (attribute, can) in
            [("", false), (r#" IsRFRetransmitter="false""#, false), (r#" IsRFRetransmitter="true""#, true)]
        {
            let xml = format!(
                r#"<KNX {ROOT}><ManufacturerData><Manufacturer RefId="M-00FA"><Hardware><Hardware Id="M-00FA_H-1" Name="Hardware" SerialNumber="1" VersionNumber="1" HasIndividualAddress="true" HasApplicationProgram="true"{attribute}><Products><Product Id="M-00FA_H-1_P-1" Text="Fixture" OrderNumber="F-1" IsRailMounted="false" DefaultLanguage="en-US"/></Products><Hardware2Programs><Hardware2Program Id="M-00FA_H-1_HP-1" MediumTypes="MT-2"><ApplicationProgramRef RefId="{AP1}"/></Hardware2Program></Hardware2Programs></Hardware></Hardware></Manufacturer></ManufacturerData></KNX>"#
            );
            let document: HardwareKnx = crate::xml::from_str(&xml).expect("hardware fixture parses");

            let pairing = document
                .resolve_application_program_pairing(AP1, None)
                .expect("the relation resolves")
                .expect("the relation binds the program");

            assert_eq!(pairing.is_rf_retransmitter, can, "{attribute}");
            assert!(document.hardware("M-00FA_H-1").is_some() && document.hardware("M-00FA_H-2").is_none());
        }
    }

    /// The relation says how its device receives and sends on RF, and the
    /// hardware does where the schema writes it there. Only `Slow` is
    /// slow; a device that names a capability is an RF Multi device unless
    /// it sends `Ready`; and a program is an RF Multi program as soon as
    /// either side is other than `Ready`.
    #[test]
    fn the_pairing_reports_what_its_hardware_is_on_rf() {
        for (on_hardware, on_relation, slowly, multi_device, multi_program) in [
            ("", "", false, false, false),
            ("", r#" RFRxCapabilities="Slow""#, true, true, true),
            (r#" RFRxCapabilities="Slow""#, "", true, true, true),
            ("", r#" RFRxCapabilities="ReadyFast""#, false, true, true),
            ("", r#" RFRxCapabilities="Ready" RFTxCapabilities="ReadyFastSlow""#, false, true, true),
            ("", r#" RFRxCapabilities="Ready" RFTxCapabilities="Ready""#, false, false, false),
            ("", r#" RFRxCapabilities="ReadyFast" RFTxCapabilities="Ready""#, false, false, true),
            ("", r#" RFTxCapabilities="Ready""#, false, false, false),
        ] {
            let xml = format!(
                r#"<KNX {ROOT}><ManufacturerData><Manufacturer RefId="M-00FA"><Hardware><Hardware Id="M-00FA_H-1" Name="Hardware" SerialNumber="1" VersionNumber="1" HasIndividualAddress="true" HasApplicationProgram="true"{on_hardware}><Products><Product Id="M-00FA_H-1_P-1" Text="Fixture" OrderNumber="F-1" IsRailMounted="false" DefaultLanguage="en-US"/></Products><Hardware2Programs><Hardware2Program Id="M-00FA_H-1_HP-1" MediumTypes="MT-2"{on_relation}><ApplicationProgramRef RefId="{AP1}"/></Hardware2Program></Hardware2Programs></Hardware></Hardware></Manufacturer></ManufacturerData></KNX>"#
            );
            let document: HardwareKnx = crate::xml::from_str(&xml).expect("hardware fixture parses");

            let pairing = document
                .resolve_application_program_pairing(AP1, None)
                .expect("the relation resolves")
                .expect("the relation binds the program");

            assert_eq!(pairing.rf.receives_slowly(), slowly, "{on_hardware}{on_relation}");
            assert_eq!(pairing.rf.is_multi_device(), multi_device, "{on_hardware}{on_relation}");
            assert_eq!(pairing.rf.multi_program, multi_program, "{on_hardware}{on_relation}");
        }
    }

    #[test]
    fn coupler_capabilities_are_a_set_of_known_names() {
        use CouplerCapability::{RfReady, SecurityProxy, SegmentCoupler};

        assert!(CouplerCapability::parse_list("").is_empty());

        // Products write the same two names in either order.
        assert_eq!(CouplerCapability::parse_list("SecurityProxy SegmentCoupler"), [SecurityProxy, SegmentCoupler]);
        assert_eq!(CouplerCapability::parse_list("SegmentCoupler SecurityProxy"), [SecurityProxy, SegmentCoupler]);

        // A name of a later schema is skipped, the known ones stay.
        assert_eq!(CouplerCapability::parse_list("RfReady  Teleporter RfReady"), [RfReady]);
    }
}
