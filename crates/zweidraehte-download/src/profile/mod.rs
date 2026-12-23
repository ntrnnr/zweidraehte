//! Capabilities and resources associated with a device mask version.
//!
//! A profile combines one Master Data mask configuration (selected by mask
//! identifier and legacy version) with the built-in profiles the application
//! program adds. Every lookup asks Master Data first and the built-in
//! profiles second, except where noted: some values come from Master Data
//! only, and a mask without configuration data offers no resources at all,
//! not even the built-in ones.
//!
//! What every device of a family does and Master Data does not say is a
//! fact of the mask's family, stated in the `family` module. The profile
//! answers from it, so its callers never look into a mask version
//! themselves.

mod builtin;
mod family;
mod schema;

pub use builtin::{BuiltinProfile, ProgramProfileFacts};
use family::Family;
pub use family::SerialAddressing;
pub(crate) use family::{CouplerMemory, TableFormat};
pub use schema::{
    AccessRight, DeviceAccess, FeatureName, ManagementModel, ManagementStyle, MemoryType, ResourceFlavour,
    ResourceName, UnknownSchemaValue,
};

use crate::image::{Image, Segment};
use crate::location::{AddressSpace, ImageRange, ResourceLocation};
use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::product::LoadProcedureStyle;
use zweidraehte_ets_files::schema::LoadControl;
use zweidraehte_ets_files::schema::master_data::{HawkConfigurationData, Location, MaskVersion, ResourceAccess};
use zweidraehte_proto::device::MaskVersion as Descriptor;
use zweidraehte_proto::pdt::PropertyDataType;

/// Mask version of the placeholder used while a secure device cannot yet
/// report its descriptor.
pub const LOCKED_MASK_VERSION: u16 = 0xFFFF;

// ========================================================================
// Mask identifiers
// ========================================================================

/// Whether a device that reports `descriptor` has to say its management
/// descriptor (the device object's PID 72) before its mask is known:
/// devices of such a mask version come in variants.
pub(crate) fn mask_has_variants(descriptor: u16) -> bool {
    family::has_variants(Descriptor::from(descriptor))
}

/// The identifier Master Data files the mask of a device under that
/// reports `descriptor` and, for a variant, `management_descriptor`.
pub(crate) fn mask_id(descriptor: u16, management_descriptor: Option<&[u8]>) -> String {
    family::mask_id(Descriptor::from(descriptor), management_descriptor)
}

/// Whether a device that reports `descriptor` is a coupler, whatever its
/// medium, firmware version and management model.
pub fn is_coupler_mask(descriptor: u16) -> bool {
    family::is_coupler(Descriptor::from(descriptor))
}

/// The entry of Master Data a product means by `mask_id`.
pub(crate) fn master_data_mask_id(mask_id: &str) -> &str {
    family::master_data_id(mask_id)
}

/// Whether the devices of `mask` take their individual address by KNX
/// serial number, as their profile requires it. `None` for a mask whose
/// management model is not one the engine knows.
pub fn mask_serial_addressing(mask: &MaskVersion) -> Option<SerialAddressing> {
    let model = mask.management_model.parse().ok()?;

    Some(Family::of(model, Descriptor::from(mask.mask_version_code)).serial_addressing)
}

/// Whether a program for `mask` has to bring a segment for its association
/// table, for its group communication to be built.
pub(crate) fn mask_requires_association_segment(mask: &MaskVersion) -> bool {
    mask.management_model
        .parse()
        .is_ok_and(|model| Family::of(model, Descriptor::from(mask.mask_version_code)).association_segment_required)
}

/// Whether the mask a product names by `mask_id` is a KNXnet/IP router's:
/// a coupler on a twisted-pair line whose main side is the IP network.
pub fn names_ip_router(mask_id: &str) -> bool {
    family::mask_version_of(mask_id).is_some_and(family::is_ip_router)
}

/// Whether a device of the mask a product names by `mask_id` has a
/// KNXnet/IP side: its medium is KNX IP, or it is a KNXnet/IP router.
pub(crate) fn names_knx_ip_side(mask_id: &str) -> bool {
    family::mask_version_of(mask_id).is_some_and(family::has_knx_ip_side)
}

/// Whether the medium of a device that reports `descriptor` is KNX IP.
pub(crate) fn mask_is_on_knx_ip(descriptor: u16) -> bool {
    family::is_on_knx_ip(Descriptor::from(descriptor))
}

/// Master Data that cannot form a device profile.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileError {
    #[error("Master Data has no mask version `{0}`")]
    UnknownMask(String),

    #[error("mask `{mask}`: {value}")]
    UnknownValue { mask: String, value: UnknownSchemaValue },

    #[error("mask `{mask}`: {message}")]
    Invalid { mask: String, message: String },
}

/// An interface object a mask or profile declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceObject {
    pub object_type: u16,
    pub index: Option<u8>,
    /// Property identifiers and their data types, in declaration order.
    pub properties: Vec<(u16, Option<PropertyDataType>)>,
}

/// The result of a resource lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceInfo {
    /// Where the tool reads or writes the resource.
    pub location: Option<ResourceLocation>,
    /// Where the value sits in the image, when that differs from `location`.
    pub image_location: Option<ResourceLocation>,
    pub flavour: Option<ResourceFlavour>,
    pub length: u32,
    pub optional: bool,
}

impl ResourceInfo {
    /// The image location if declared, else the access location.
    pub fn image_or_access_location(&self) -> Option<ResourceLocation> {
        self.image_location.or(self.location)
    }
}

/// Whether a procedure loads or unloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcedureKind {
    Load,
    Unload,
}

/// A default procedure of the mask.
#[derive(Debug, Clone, PartialEq)]
pub struct MaskProcedure {
    pub kind: ProcedureKind,
    /// The `ProcedureSubType` spelling, e.g. `all`, `par,grp`, `cfg`.
    pub subtype: Option<String>,
    pub access: Vec<DeviceAccess>,
    pub controls: Vec<LoadControl>,
}

#[derive(Debug, Clone, PartialEq)]
struct Resource {
    name: ResourceName,
    access: Vec<DeviceAccess>,
    styles: Vec<ManagementStyle>,
    info: ResourceInfo,
}

#[derive(Debug, Clone, PartialEq)]
struct MemorySegment {
    location: ResourceLocation,
    length: u32,
    optional: bool,
    write: AccessRight,
    memory_type: Option<MemoryType>,
}

/// The parsed `HawkConfigurationData` of one mask and legacy version.
#[derive(Debug, Clone, PartialEq)]
struct Configuration {
    system_plugin: Option<String>,
    features: Vec<(FeatureName, i32)>,
    resources: Vec<Resource>,
    procedures: Vec<MaskProcedure>,
    interface_objects: Vec<InterfaceObject>,
    memory_segments: Vec<MemorySegment>,
}

/// A mask version's capabilities, resources and default procedures.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceProfile {
    mask_id: String,
    mask_version: u16,
    legacy_version: u32,
    /// What the mask's family does beyond its Master Data. The management
    /// model that selects it is not kept: a task that could ask for it
    /// could branch on it.
    family: Family,
    medium_type: Option<String>,
    other_medium_type: Option<String>,
    management_descriptor_01: Option<[u8; 10]>,
    mask_entries: Vec<(String, u16)>,
    downward_compatible: Vec<String>,
    configuration: Option<Configuration>,
    builtins: Vec<BuiltinProfile>,
    interface_objects: Vec<InterfaceObject>,
}

impl DeviceProfile {
    /// The profile of mask `mask_id` (e.g. `MV-07B0`, or a descriptor-qualified
    /// `MV-0300-…`) at `legacy_version`, extended by `builtins`.
    ///
    /// A legacy version without configuration data yields a profile without
    /// resources, procedures or canvases, not an error.
    pub fn from_master_data(
        master_data: &MasterData,
        mask_id: &str,
        legacy_version: u32,
        builtins: Vec<BuiltinProfile>,
    ) -> Result<Self, ProfileError> {
        let mask = master_data.get_mask_version(mask_id).ok_or_else(|| ProfileError::UnknownMask(mask_id.into()))?;
        Self::from_mask(mask, legacy_version, builtins)
    }

    /// The profile a program is loaded by: mask `mask_id` extended by
    /// `builtins`, in the configuration its family is loaded by.
    ///
    /// Master Data may describe a mask in a legacy configuration beside
    /// its current one. A family that is loaded by a legacy configuration
    /// takes it unless the program asks for the `current_style`; every
    /// other family takes the current one.
    pub fn for_program(
        master_data: &MasterData,
        mask_id: &str,
        current_style: bool,
        builtins: Vec<BuiltinProfile>,
    ) -> Result<Self, ProfileError> {
        let mask = master_data.get_mask_version(mask_id).ok_or_else(|| ProfileError::UnknownMask(mask_id.into()))?;
        let model = mask
            .management_model
            .parse()
            .map_err(|value| ProfileError::UnknownValue { mask: mask.id.clone(), value })?;

        let legacy_version = match Family::of(model, Descriptor::from(mask.mask_version_code)).legacy_configuration {
            Some(version) if !current_style => version,
            _ => 0,
        };

        Self::from_mask(mask, legacy_version, builtins)
    }

    pub fn from_mask(
        mask: &MaskVersion,
        legacy_version: u32,
        builtins: Vec<BuiltinProfile>,
    ) -> Result<Self, ProfileError> {
        let unknown = |value| ProfileError::UnknownValue { mask: mask.id.clone(), value };
        let invalid = |message: String| ProfileError::Invalid { mask: mask.id.clone(), message };

        let management_model = mask.management_model.parse().map_err(unknown)?;
        let mask_entries = mask
            .mask_entries()
            .map(|entry| {
                let address = u16::try_from(entry.address)
                    .map_err(|_| invalid(format!("mask entry `{}` lies above 64 KiB", entry.name)))?;

                // Product fixups reference an entry by its ID; the part after
                // `_ME-` identifies it within the mask.
                let key = entry.id.rsplit_once("_ME-").map_or(entry.id.as_str(), |(_, suffix)| suffix);

                Ok((key.to_owned(), address))
            })
            .collect::<Result<_, ProfileError>>()?;

        let configuration =
            match i32::try_from(legacy_version).ok().and_then(|version| mask.hawk_config_for_legacy_version(version)) {
                Some(configuration) => Some(Configuration::parse(configuration).map_err(|error| match error {
                    ParseError::Unknown(value) => unknown(value),
                    ParseError::Invalid(message) => invalid(message),
                })?),
                None => None,
            };

        Ok(Self::assemble(
            mask.id.clone(),
            mask.mask_version_code,
            legacy_version,
            management_model,
            mask.medium_type_ref_id.clone(),
            mask.other_medium_type_ref_id.clone(),
            mask.management_descriptor_01,
            mask_entries,
            mask.downward_compatible_mask_ids().map(str::to_owned).collect(),
            configuration,
            builtins,
        ))
    }

    /// The placeholder for a device whose security hides its descriptor: an
    /// empty mask with only the Data Secure profile.
    pub fn locked() -> Self {
        Self::assemble(
            "MV-FFFF".into(),
            LOCKED_MASK_VERSION,
            0,
            ManagementModel::None,
            None,
            None,
            None,
            Vec::new(),
            Vec::new(),
            None,
            vec![BuiltinProfile::DataSecurity],
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble(
        mask_id: String,
        mask_version: u16,
        legacy_version: u32,
        management_model: ManagementModel,
        medium_type: Option<String>,
        other_medium_type: Option<String>,
        management_descriptor_01: Option<[u8; 10]>,
        mask_entries: Vec<(String, u16)>,
        downward_compatible: Vec<String>,
        configuration: Option<Configuration>,
        builtins: Vec<BuiltinProfile>,
    ) -> Self {
        let mut interface_objects = configuration.as_ref().map_or_else(Vec::new, |c| c.interface_objects.clone());

        for builtin in &builtins {
            merge_interface_objects(&mut interface_objects, builtin.interface_objects());
        }

        Self {
            mask_id,
            mask_version,
            legacy_version,
            family: Family::of(management_model, Descriptor::from(mask_version)),
            medium_type,
            other_medium_type,
            management_descriptor_01,
            mask_entries,
            downward_compatible,
            configuration,
            builtins,
            interface_objects,
        }
    }

    // ====================================================================
    // Identity
    // ====================================================================

    pub fn mask_id(&self) -> &str {
        &self.mask_id
    }

    pub fn mask_version(&self) -> u16 {
        self.mask_version
    }

    /// Whether the mask is a coupler's, whatever its medium, firmware
    /// version and management model.
    pub fn is_coupler(&self) -> bool {
        is_coupler_mask(self.mask_version)
    }

    /// Whether the mask is a KNXnet/IP router's, whose main side is the IP
    /// network although Master Data names twisted pair as its only medium.
    pub fn is_ip_router(&self) -> bool {
        family::is_ip_router(Descriptor::from(self.mask_version))
    }

    pub fn legacy_version(&self) -> u32 {
        self.legacy_version
    }

    pub fn medium_type(&self) -> Option<&str> {
        self.medium_type.as_deref()
    }

    pub fn other_medium_type(&self) -> Option<&str> {
        self.other_medium_type.as_deref()
    }

    pub fn management_descriptor_01(&self) -> Option<[u8; 10]> {
        self.management_descriptor_01
    }

    pub fn builtins(&self) -> &[BuiltinProfile] {
        &self.builtins
    }

    /// Whether the mask configuration names a system plug-in.
    pub fn system_plugin(&self) -> Option<&str> {
        self.configuration.as_ref().and_then(|c| c.system_plugin.as_deref())
    }

    /// The address of the ROM entry point whose ID ends in `_ME-{name}`.
    pub fn mask_entry(&self, name: &str) -> Option<u16> {
        self.mask_entries.iter().find(|(entry, _)| entry == name).map(|(_, address)| *address)
    }

    /// Whether programs written for mask `mask_id` run here: the identifier
    /// is a prefix of this mask's, or this mask lists it as downward
    /// compatible.
    pub fn is_downward_compatible_to(&self, mask_id: &str) -> bool {
        self.mask_id.starts_with(mask_id) || self.downward_compatible.iter().any(|id| id == mask_id)
    }

    // ====================================================================
    // Resources
    // ====================================================================

    /// The first resource `name` reachable through `access`, restricted to
    /// `style` when given and the resource declares styles.
    ///
    /// A `local2` miss retries `remote`. Only then are the built-in profiles
    /// asked. A mask without configuration data has no resources.
    pub fn resource(
        &self,
        name: ResourceName,
        access: DeviceAccess,
        style: Option<ManagementStyle>,
    ) -> Option<ResourceInfo> {
        let configuration = self.configuration.as_ref()?;

        let matching = |access: DeviceAccess| {
            configuration.resources.iter().find(|resource| {
                resource.name == name
                    && resource.access.contains(&access)
                    && style.is_none_or(|style| resource.styles.is_empty() || resource.styles.contains(&style))
            })
        };

        let found = matching(access)
            .or_else(|| (access == DeviceAccess::Local2).then(|| matching(DeviceAccess::Remote)).flatten());
        if let Some(resource) = found {
            return Some(resource.info);
        }

        self.builtins.iter().find_map(|builtin| builtin.resource(name))
    }

    /// Remote lookup without a style restriction.
    pub fn remote_resource(&self, name: ResourceName) -> Option<ResourceInfo> {
        self.resource(name, DeviceAccess::Remote, None)
    }

    // ====================================================================
    // Features
    // ====================================================================

    /// A feature's value: Master Data, then built-in profiles, then for the
    /// two table flavours a value derived from the table resource.
    pub fn feature(&self, name: FeatureName) -> Option<i32> {
        if let Some(configuration) = &self.configuration
            && let Some((_, value)) = configuration.features.iter().find(|(feature, _)| *feature == name)
        {
            return Some(*value);
        }

        if let Some(value) = self.builtins.iter().find_map(|builtin| builtin.feature(name)) {
            return Some(value);
        }

        use ResourceFlavour as F;

        match name {
            FeatureName::AssociationTableFlavour => {
                match self.remote_resource(ResourceName::GroupAssociationTable)?.flavour? {
                    F::AssociationTableSystemBBig => Some(6),
                    F::AssociationTableBcu1 => Some(1),
                    F::AssociationTableBcu2 => Some(2),
                    F::AssociationTableM112 => Some(3),
                    F::AssociationTableSystemB => Some(4),
                    F::AssociationTableSystemBSmall => Some(5),
                    _ => None,
                }
            }
            FeatureName::GroupObjectTableFlavour => {
                match self.remote_resource(ResourceName::GroupObjectTable)?.flavour? {
                    F::GroupObjectTableSystem300 => Some(7),
                    F::GroupObjectTableBcu10 => Some(1),
                    F::GroupObjectTableBcu11 => Some(2),
                    F::GroupObjectTableBcu1Pl => Some(3),
                    F::GroupObjectTableBcu2 => Some(4),
                    F::GroupObjectTableM112 => Some(5),
                    F::GroupObjectTableSystemB => Some(6),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// A feature from Master Data only.
    fn master_feature(&self, name: FeatureName) -> Option<i32> {
        let configuration = self.configuration.as_ref()?;
        configuration.features.iter().find(|(feature, _)| *feature == name).map(|(_, value)| *value)
    }

    /// Index of the first application interface object. Master Data only;
    /// built-in profiles never change it.
    pub fn first_app_object_index(&self) -> u8 {
        self.master_feature(FeatureName::FirstAppObjectIdx).map_or(1, |value| value as u8)
    }

    /// Nominal restart duration in milliseconds.
    pub fn restart_time(&self) -> u32 {
        self.feature(FeatureName::RestartTime).unwrap_or(200) as u32
    }

    pub fn supports_memory_verify_mode(&self) -> bool {
        self.feature(FeatureName::VerifyMode).unwrap_or(0) != 0
    }

    /// Number of access levels; zero means the device has no authorization.
    pub fn authorize_levels(&self) -> u8 {
        self.feature(FeatureName::AuthorizeLevels).unwrap_or(0) as u8
    }

    pub fn association_table_flavour(&self) -> i32 {
        self.feature(FeatureName::AssociationTableFlavour).unwrap_or(1)
    }

    pub fn group_object_table_flavour(&self) -> i32 {
        self.feature(FeatureName::GroupObjectTableFlavour).unwrap_or(2)
    }

    /// Whether allocated segments carry an inline CRC byte.
    pub fn segments_have_inline_crc(&self) -> bool {
        self.feature(FeatureName::AllocExtraByte).unwrap_or(0) != 0
    }

    /// The stamp flavour for differential downloads; zero means none.
    pub fn download_stamp_flavour(&self) -> u32 {
        self.feature(FeatureName::DownloadStamp).unwrap_or(0) as u32
    }

    pub fn supports_differential(&self) -> bool {
        self.download_stamp_flavour() != 0
    }

    pub fn discovers_objects_by_io_list(&self) -> bool {
        self.feature(FeatureName::InterfaceObjectDiscoveryByIoList).unwrap_or(0) != 0
    }

    /// The individual address an unloaded device returns to.
    pub fn unloaded_individual_address(&self) -> u16 {
        self.feature(FeatureName::UnloadedIndividualAddress).unwrap_or(0xFFFF) as u16
    }

    /// Whether load state machines are driven through memory rather than
    /// properties: Master Data must declare `PropertyMappedLsms` as zero.
    pub fn has_memory_mapped_load_controls(&self) -> bool {
        self.master_feature(FeatureName::PropertyMappedLsms) == Some(0)
    }

    // ====================================================================
    // Capabilities
    // ====================================================================

    /// Whether the device has interface objects: its family does, or the
    /// application program adds some.
    pub fn supports_interface_objects(&self) -> bool {
        self.family.interface_objects || self.builtins.iter().any(|builtin| builtin.supports_interface_objects())
    }

    pub fn supports_confirmed_restart(&self) -> bool {
        self.builtins.iter().any(|builtin| builtin.supports_confirmed_restart())
    }

    pub fn supports_memory_extended_services(&self) -> bool {
        self.builtins.iter().any(|builtin| builtin.supports_memory_extended_services())
    }

    pub fn supports_property_extended_services(&self) -> bool {
        self.builtins.iter().any(|builtin| builtin.supports_property_extended_services())
    }

    pub fn may_support_long_frames(&self) -> bool {
        if self.builtins.iter().any(|builtin| builtin.may_support_long_frames()) {
            return true;
        }

        if self.mask_version == LOCKED_MASK_VERSION {
            return true;
        }

        if !family::medium_carries_long_frames(Descriptor::from(self.mask_version)) {
            return false;
        }

        if self.supports_interface_objects() {
            return true;
        }

        self.configuration
            .as_ref()
            .is_some_and(|c| c.resources.iter().any(|resource| resource.name == ResourceName::MaxApduLength))
    }

    /// Whether memory services may carry more than 12 data bytes.
    pub fn may_support_long_memory_services(&self) -> bool {
        if self.builtins.iter().any(|builtin| builtin.may_support_long_frames()) {
            return true;
        }

        if !self.may_support_long_frames() {
            return false;
        }

        self.family.long_memory_services
    }

    pub fn has_group_communication(&self) -> bool {
        self.remote_resource(ResourceName::GroupAssociationTable).is_some()
            || self.remote_resource(ResourceName::GroupAssociationTablePtr).is_some()
    }

    /// The layout of the device's group tables: the one that Master Data
    /// names as the flavour of its group object table, else its family's.
    pub(crate) fn table_format(&self) -> Option<TableFormat> {
        self.remote_resource(ResourceName::GroupObjectTable)
            .and_then(|resource| resource.flavour)
            .and_then(TableFormat::of_object_table)
            .or(self.family.table_format)
    }

    pub fn has_filter_table(&self) -> bool {
        self.remote_resource(ResourceName::GroupFilterTable).is_some()
            || self.remote_resource(ResourceName::GroupFilterTablePtr).is_some()
    }

    /// Whether association rows may be four bytes wide; the device descriptor
    /// decides online.
    pub fn may_have_4_byte_association_entries(&self) -> bool {
        self.resource(
            ResourceName::GroupAssociationTable,
            DeviceAccess::Remote,
            Some(ManagementStyle::LoadStateMachine),
        )
        .is_some_and(|resource| resource.flavour == Some(ResourceFlavour::AssociationTableSystemB))
    }

    pub fn has_secondary_router_object(&self) -> bool {
        self.family.secondary_router_object
    }

    /// The memory `image` holds that the device's application program
    /// writes itself while it runs. A device that has run holds other
    /// octets there than it was loaded with. `None` for a family without
    /// such memory, or where the image does not tell where it starts.
    pub(crate) fn self_written_memory(&self, image: &Image) -> Option<ImageRange> {
        self.family.checksum_limit.and_then(|limit| limit.unguarded(image))
    }

    /// Where the image holds the device's individual address, as an
    /// address in standard memory. An application download leaves its two
    /// octets alone.
    pub(crate) fn individual_address_in_image(&self) -> Option<u32> {
        self.family.individual_address
    }

    /// Memory whose values a build fixes whatever a program holds there:
    /// addresses in standard memory with their values, in ascending order.
    pub(crate) fn fixed_memory(&self) -> &'static [(u32, u8)] {
        self.family.fixed_memory
    }

    /// The interface object a second application program has, where a
    /// download of the parameters alone leaves its controls out while the
    /// device has no second program.
    pub(crate) fn second_program_object(&self) -> Option<u8> {
        self.family.second_program_object
    }

    /// The object a legacy comparison of the application identifier means
    /// where it names object 3.
    pub(crate) fn legacy_application_object(&self) -> Option<u8> {
        self.family.legacy_application_object
    }

    /// The load state machine of a second application program, where each
    /// program's own procedure may only drive its program's machines.
    pub(crate) fn second_program_machine(&self) -> Option<u8> {
        self.family.second_program_machine
    }

    /// The lowest load state machine at which a task segment announces the
    /// first application program.
    pub(crate) fn lowest_program_machine(&self) -> u8 {
        self.family.lowest_program_machine
    }

    /// Where the family keeps the PEI type, for a mask whose Master Data
    /// names no place for it.
    pub(crate) fn pei_type_location(&self) -> Option<ResourceLocation> {
        self.family.pei_type
    }

    /// Whether the coupler joins two twisted-pair segments by its family,
    /// where Master Data names one medium for its mask. It is set up so
    /// in the current programming style only.
    pub(crate) fn couples_twisted_pair(&self) -> bool {
        self.family.couples_twisted_pair && self.legacy_version == 0
    }

    /// Where the coupler keeps its settings in memory, for a family that
    /// keeps them there.
    pub(crate) fn coupler_memory(&self) -> Option<CouplerMemory> {
        self.family.coupler_memory
    }

    // ====================================================================
    // Interface objects and memory
    // ====================================================================

    /// Mask and profile interface objects, merged by object type.
    pub fn interface_objects(&self) -> &[InterfaceObject] {
        &self.interface_objects
    }

    /// The object type of the interface object at `index`: the one declared
    /// there, else the index itself where the family numbers its lowest
    /// objects by type.
    pub fn object_type_from_index(&self, index: u8) -> Option<u16> {
        if let Some(object) = self.interface_objects.iter().find(|object| object.index == Some(index)) {
            return Some(object.object_type);
        }

        (index < self.family.implicit_object_types).then_some(u16::from(index))
    }

    /// The declared write width of the property a property location names,
    /// or 0 when undeclared.
    pub fn property_element_size(&self, location: &ResourceLocation) -> u16 {
        let first_app = self.first_app_object_index();

        let object = match location.space() {
            AddressSpace::SystemProperty => {
                self.interface_objects.iter().find(|object| object.index.map(u16::from) == Some(location.object()))
            }
            AddressSpace::AppProperty if first_app > 0 => self.interface_objects.iter().find(|object| {
                object.index.map(u16::from) == Some(location.object().wrapping_add(u16::from(first_app)))
            }),
            AddressSpace::Property => {
                self.interface_objects.iter().find(|object| object.object_type == location.object())
            }
            _ => None,
        };

        object
            .and_then(|object| object.properties.iter().find(|(id, _)| *id == location.property_id()))
            .and_then(|(_, data_type)| *data_type)
            .map_or(0, |data_type| data_type.element_size(true))
    }

    /// Zero, undefined canvases for the mask's mandatory, configurable EEPROM.
    pub fn memory_segments(&self) -> Vec<Segment> {
        let Some(configuration) = &self.configuration else { return Vec::new() };

        configuration
            .memory_segments
            .iter()
            .filter(|segment| {
                !segment.optional
                    && segment.write >= AccessRight::Configuration
                    && segment.memory_type == Some(MemoryType::Eeprom)
            })
            .map(|segment| Segment::canvas(segment.location, segment.length))
            .collect()
    }

    /// The mask's default procedures, in document order.
    pub fn procedures(&self) -> &[MaskProcedure] {
        self.configuration.as_ref().map_or(&[], |c| &c.procedures)
    }

    /// The management style an image is built for.
    ///
    /// A constant `ManagementStyle` resource decides (1 means simple, any
    /// other value load state machines). Without one, a product using the
    /// mask's default procedure is built for simple management where its
    /// family is loaded that way by default (a BCU 2); every other device
    /// for load state machines. Executing on a live device can still
    /// observe a different style; this is the build-time rule.
    pub fn build_management_style(&self, access: DeviceAccess, style: LoadProcedureStyle) -> ManagementStyle {
        if let Some(resource) = self.resource(ResourceName::ManagementStyle, access, None)
            && let Some(location) = resource.location
            && location.space() == AddressSpace::Constant
        {
            return if location.start() != 1 { ManagementStyle::LoadStateMachine } else { ManagementStyle::Simple };
        }

        if self.family.simple_management_by_default && style == LoadProcedureStyle::Default {
            ManagementStyle::Simple
        } else {
            ManagementStyle::LoadStateMachine
        }
    }
}

/// Merge `additions` into `objects`: a new object type is appended; an
/// existing one gains a missing index, missing property data types and new
/// properties. Existing declarations always win.
fn merge_interface_objects(objects: &mut Vec<InterfaceObject>, additions: Vec<InterfaceObject>) {
    for addition in additions {
        let Some(existing) = objects.iter_mut().find(|object| object.object_type == addition.object_type) else {
            objects.push(addition);

            continue;
        };

        if existing.index.is_none() && addition.index.is_some() {
            existing.index = addition.index;
        }

        for (id, data_type) in addition.properties {
            match existing.properties.iter_mut().find(|(existing_id, _)| *existing_id == id) {
                None => existing.properties.push((id, data_type)),
                Some((_, existing_type @ None)) if data_type.is_some() => *existing_type = data_type,
                Some(_) => {}
            }
        }
    }
}

// ========================================================================
// Master Data parsing
// ========================================================================

enum ParseError {
    Unknown(UnknownSchemaValue),
    Invalid(String),
}

impl From<UnknownSchemaValue> for ParseError {
    fn from(value: UnknownSchemaValue) -> Self {
        Self::Unknown(value)
    }
}

impl Configuration {
    fn parse(xml: &HawkConfigurationData) -> Result<Self, ParseError> {
        let features =
            xml.features
                .iter()
                .flat_map(|features| &features.features)
                .map(|feature| {
                    let name = feature.name.parse()?;
                    let value = feature.value.parse().map_err(|_| {
                        ParseError::Invalid(format!("feature `{}` has non-integer value", feature.name))
                    })?;

                    Ok((name, value))
                })
                .collect::<Result<_, ParseError>>()?;

        let resources = xml
            .resources
            .iter()
            .flat_map(|resources| &resources.resources)
            .map(|resource| {
                Ok(Resource {
                    name: resource.name.parse()?,
                    access: access_list(resource.access.as_ref().map(|set| set.iter()))?,
                    styles: resource
                        .management_style
                        .iter()
                        .flat_map(|styles| styles.iter())
                        .map(|style| style.as_str().parse())
                        .collect::<Result<_, _>>()?,
                    info: ResourceInfo {
                        location: resource.location.as_ref().map(location_from_xml).transpose()?,
                        image_location: resource.image_location.as_ref().map(location_from_xml).transpose()?,
                        flavour: resource
                            .resource_type
                            .as_ref()
                            .and_then(|kind| kind.flavour.as_deref())
                            .map(str::parse)
                            .transpose()?,
                        length: resource.resource_type.as_ref().map_or(0, |kind| kind.length),
                        optional: resource.optional.unwrap_or(false),
                    },
                })
            })
            .collect::<Result<_, ParseError>>()?;

        let procedures = xml
            .procedures
            .iter()
            .flat_map(|procedures| &procedures.procedures)
            .map(|procedure| {
                let kind = match procedure.procedure_type.as_str() {
                    "Load" => ProcedureKind::Load,
                    "Unload" => ProcedureKind::Unload,
                    other => {
                        return Err(ParseError::Unknown(UnknownSchemaValue {
                            kind: "procedure type",
                            value: other.into(),
                        }));
                    }
                };

                Ok(MaskProcedure {
                    kind,
                    subtype: procedure.procedure_sub_type.clone(),
                    access: access_list(procedure.access.as_ref().map(|set| set.iter()))?,
                    controls: procedure.controls.clone(),
                })
            })
            .collect::<Result<_, ParseError>>()?;

        let interface_objects = xml
            .interface_objects
            .iter()
            .flat_map(|objects| &objects.objects)
            .map(|object| {
                let object_type = object
                    .object_type
                    .ok_or_else(|| ParseError::Invalid("interface object without object type".into()))?;
                let properties = object
                    .properties
                    .iter()
                    .map(|property| {
                        let data_type = PropertyDataType::from_name(&property.property_data_type).ok_or_else(|| {
                            ParseError::Unknown(UnknownSchemaValue {
                                kind: "property data type",
                                value: property.property_data_type.clone(),
                            })
                        })?;

                        Ok((property.property_id, Some(data_type)))
                    })
                    .collect::<Result<_, ParseError>>()?;

                Ok(InterfaceObject { object_type, index: object.index, properties })
            })
            .collect::<Result<_, ParseError>>()?;

        let memory_segments = xml
            .memory_segments
            .iter()
            .flat_map(|segments| &segments.segments)
            .map(|segment| {
                Ok(MemorySegment {
                    location: location_from_xml(&segment.location)?,
                    length: segment.length,
                    optional: segment.optional.unwrap_or(false),
                    write: segment.access_rights.write.parse()?,
                    memory_type: segment.memory_type.as_deref().map(str::parse).transpose()?,
                })
            })
            .collect::<Result<_, ParseError>>()?;

        Ok(Self {
            system_plugin: xml.ets3_system_plugin.clone().filter(|plugin| !plugin.is_empty()),
            features,
            resources,
            procedures,
            interface_objects,
            memory_segments,
        })
    }
}

/// An access token list; an absent attribute matches no access path.
fn access_list<'a>(tokens: Option<impl Iterator<Item = &'a ResourceAccess>>) -> Result<Vec<DeviceAccess>, ParseError> {
    tokens.into_iter().flatten().map(|token| Ok(token.as_str().parse()?)).collect()
}

/// A resource location from its Master Data form. Absent numeric fields are
/// zero; an analog channel keeps only its low byte.
fn location_from_xml(location: &Location) -> Result<ResourceLocation, ParseError> {
    let object = location.interface_object_ref.unwrap_or(0);
    let property = location.property_id.unwrap_or(0);
    let start = location.start_address.unwrap_or(0);
    let occurrence = location.occurrence.unwrap_or(0);

    Ok(match location.address_space.as_str() {
        "None" => ResourceLocation::NONE,
        "StandardMemory" => ResourceLocation::memory(AddressSpace::StandardMemory, start),
        "UserMemory" => ResourceLocation::memory(AddressSpace::UserMemory, start),
        "LcSlaveMemory" => ResourceLocation::memory(AddressSpace::LcSlaveMemory, start),
        "LcFilterMemory" => ResourceLocation::memory(AddressSpace::LcFilterMemory, start),
        "SystemProperty" => ResourceLocation::system_property(object, property, start),
        "AppProperty" => ResourceLocation::app_property(object, property, start),
        "ADC" => ResourceLocation::memory(AddressSpace::Adc, start & 0xFF),
        "Constant" => ResourceLocation::memory(AddressSpace::Constant, start),
        "Property" => ResourceLocation::property(object, occurrence, property, start),
        "RelativeMemory" => ResourceLocation::relative_memory(object, start),
        "RelativeMemoryByObjectType" => ResourceLocation::relative_memory_by_object_type(object, occurrence, start),
        "Pointer" => {
            // An absent target is the schema's first resource name.
            let target = location.ptr_resource.as_deref().map(str::parse::<ResourceName>).transpose()?;
            ResourceLocation::pointer(target.map_or(0, |name| name as u32))
        }
        other => {
            return Err(ParseError::Unknown(UnknownSchemaValue { kind: "address space", value: other.into() }));
        }
    })
}

#[cfg(test)]
mod tests;
