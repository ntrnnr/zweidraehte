//! Application program inputs used to build the device image and procedure.

use base64::Engine;
use std::collections::{BTreeMap, BTreeSet};

use zweidraehte_ets_files::product::{
    ApplicationIdentity, LoadProcedureStyle, MaterializedModule, MaterializedModuleArgument, ProductData,
    ProductProgrammingOptions, Segment,
};
use zweidraehte_ets_files::schema::{CouplerCapability, LoadControl};

use super::{Parameter, ProviderError};
use crate::{ImageRange, ResourceLocation};

/// An application program with every product reference resolved.
#[derive(Debug, Clone)]
pub struct Application {
    /// The application program ID, e.g. `M-00FA_A-0306-02-0000`.
    pub id: String,
    /// Manufacturer, application number and version as the task segment
    /// announces them, and the PEI type.
    pub identity: ApplicationIdentity,
    /// The exact mask version reference, e.g. `MV-0705`.
    pub mask_version: String,
    pub load_style: LoadProcedureStyle,
    /// The product's own procedures in document order, then each active
    /// module instance's in roster order.
    pub fragments: Vec<Fragment>,
    pub segments: Vec<ProgramSegment>,
    pub fixups: Vec<Fixup>,
    pub tables: GroupTables,
    /// Every object number the program declares, active or not. Table
    /// formats that reserve a row per declared object size from this.
    pub declared_objects: Vec<u16>,
    pub options: ProductProgrammingOptions,
    /// Optional product message explaining why its application cannot be loaded over
    /// the bus.
    pub not_loadable_message: Option<String>,
    /// The program's own texts by message id. A load control names the one to
    /// show when it fails.
    // TODO: offer them in the user's language; the program's translations are
    // not read here.
    pub messages: BTreeMap<String, String>,
    /// Device-controlled ranges to exclude when comparing the installed
    /// configuration with the project.
    pub compare_excluded: Vec<ImageRange>,
    /// Product-declared coupler capabilities. Empty when the product declares none.
    pub coupler_capabilities: Vec<CouplerCapability>,
    /// The hardware type a device has to report for this program, where
    /// the program names one. A program whose image fills the device's
    /// hardware type says the same there; this is for those without.
    pub hardware_type: Option<Vec<u8>>,
    /// Initial factory contents declared by the hardware for this program, if
    /// available.
    pub factory: Option<std::sync::Arc<crate::factory::FactoryImage>>,
    /// Stored values in write order. Only the first application is
    /// configurable; the second's list is empty.
    pub parameters: Vec<Parameter>,
}

/// One load procedure of the product or of a module instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    /// `None` for a complete product procedure.
    pub merge_id: Option<u8>,
    /// The module instance this fragment was instantiated for.
    pub module_instance: Option<String>,
    pub controls: Vec<LoadControl>,
}

/// One allocated product segment and its initial contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramSegment {
    /// The segment's product ID; load controls reference segments by it.
    pub id: String,
    pub location: ResourceLocation,
    /// Initial contents, as long as the allocation.
    pub data: Vec<u8>,
    /// Which bits of `data` the product defines; as long as `data`.
    pub mask: Vec<u8>,
    /// `EEPROM`, `RAM` or absent, as declared.
    pub memory_type: Option<String>,
}

/// A two-byte big-endian mask entry-point address to write at `location`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fixup {
    pub location: ResourceLocation,
    /// The mask ROM entry point's name.
    pub entry_point: String,
}

/// Where the product places its group communication tables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupTables {
    pub addresses: Option<TableLocation>,
    pub associations: Option<TableLocation>,
    pub objects: Option<TableLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableLocation {
    pub location: ResourceLocation,
    /// Declared capacity in entries, where the product declares one.
    pub max_entries: Option<u32>,
}

impl Application {
    /// How many group addresses the device can encrypt or decrypt between its
    /// two sides; 0 where it is no security proxy.
    ///
    /// The table size of the program only counts for hardware that declares the
    /// capability. The first version of a coupler can have it in its program
    /// without the properties the table is written to.
    pub(crate) fn proxied_group_capacity(&self) -> u16 {
        if !self.coupler_capabilities.contains(&CouplerCapability::SecurityProxy) {
            return 0;
        }

        self.options.max_security_proxy_group_key_table_entries().value
    }

    /// The manufacturer the program was first made for, where its ID names
    /// one in a last part, as `M-0007_A-A018-11-2E6B-O0002` names `0002h`.
    /// A program one manufacturer sells for another's hardware has it.
    /// Manufacturer zero is none.
    pub fn original_manufacturer(&self) -> Option<u16> {
        let (_, original) = self.id.rsplit_once("-O")?;

        // `from_str_radix` alone would take a sign.
        if original.len() != 4 || !original.bytes().all(|digit| digit.is_ascii_hexdigit()) {
            return None;
        }

        u16::from_str_radix(original, 16).ok().filter(|original| *original != 0)
    }

    /// Normalize `product`, whose module geometry must be resolved.
    ///
    /// The result has no parameters; [`super::Device::new`] attaches them.
    pub fn from_product(product: &ProductData) -> Result<Self, ProviderError> {
        // Segments are their allocated size. Authored data and mask are
        // padded with zeros; without a mask, the authored bytes are defined
        // and the rest of the allocation is not.
        let segments = product
            .segments()
            .iter()
            .map(|segment| {
                let size = segment.size as usize;
                if segment.data.len() > size {
                    return Err(ProviderError::ProductData(format!(
                        "segment {} has more data than its size",
                        segment.id
                    )));
                }

                let mut data = segment.data.clone();
                data.resize(size, 0);

                let mask = match &segment.mask {
                    Some(mask) if mask.len() == segment.data.len() => {
                        let mut mask = mask.clone();
                        mask.resize(size, 0);

                        mask
                    }
                    Some(_) => {
                        return Err(ProviderError::ProductData(format!(
                            "segment {} has a mask of another length than its data",
                            segment.id
                        )));
                    }
                    None => {
                        let mut mask = vec![0xFF; segment.data.len()];
                        mask.resize(size, 0);

                        mask
                    }
                };

                Ok(ProgramSegment {
                    id: segment.id.clone(),
                    location: segment_location(product, segment)?,
                    data,
                    mask,
                    memory_type: segment.memory_type.clone(),
                })
            })
            .collect::<Result<Vec<_>, ProviderError>>()?;

        let in_segment = |purpose: &str, segment_id: &str, offset: u32| {
            let segment = segments.iter().find(|segment| segment.id == segment_id).ok_or_else(|| {
                ProviderError::ProductData(format!("{purpose} refers to missing segment {segment_id}"))
            })?;
            let start = segment
                .location
                .start()
                .checked_add(offset)
                .ok_or_else(|| ProviderError::ProductData(format!("{purpose} lies beyond its segment's space")))?;

            Ok::<_, ProviderError>(segment.location.with_start(start))
        };

        let mut fixups = Vec::new();
        for fixup in product.fixups() {
            for &offset in &fixup.offsets {
                fixups.push(Fixup {
                    location: in_segment(&format!("fixup {}", fixup.function), &fixup.code_segment, offset)?,
                    entry_point: fixup.function.clone(),
                });
            }
        }

        // What a comparison leaves out lies where the image has it: memory
        // by its place in a code segment, as a fixup's, and a property by
        // its object.
        //
        // An exclusion that names no segment of the program, or no object,
        // excludes nothing. It is not refused as a fixup would be: it only
        // says how a device is read back, and a product must stay loadable
        // whatever it says there.
        let exclusions = product.compare_exclusions();

        let mut compare_excluded = Vec::new();
        for excluded in &exclusions.exclude_memory {
            if let Ok(location) = in_segment("a comparison exclusion", &excluded.code_segment, excluded.offset) {
                compare_excluded.push(ImageRange::new(location, excluded.size));
            }
        }

        for excluded in &exclusions.exclude_property {
            let location = match (excluded.object_index, excluded.object_type) {
                (Some(index), _) => {
                    ResourceLocation::system_property(u16::from(index), excluded.property_id, excluded.offset)
                }
                (None, Some(object_type)) => ResourceLocation::property(
                    object_type,
                    excluded.occurrence.unwrap_or(0),
                    excluded.property_id,
                    excluded.offset,
                ),
                (None, None) => continue,
            };

            compare_excluded.push(ImageRange::new(location, excluded.size));
        }

        let table = |name: &str, segment: Option<&str>, offset: u32, max_entries: Option<u32>| {
            segment
                .map(|segment| Ok(TableLocation { location: in_segment(name, segment, offset)?, max_entries }))
                .transpose()
        };
        let tables = GroupTables {
            addresses: table(
                "the address table",
                product.address_table_segment(),
                product.address_table_offset(),
                product.address_table_max_entries(),
            )?,
            associations: table(
                "the association table",
                product.association_table_segment(),
                product.association_table_offset(),
                product.association_table_max_entries(),
            )?,
            objects: table(
                "the object table",
                product.com_object_table_segment(),
                product.com_object_table_offset(),
                None,
            )?,
        };

        let mut fragments: Vec<_> = product
            .load_procedures()
            .iter()
            .map(|procedure| Fragment {
                merge_id: procedure.merge_id,
                module_instance: None,
                controls: procedure.controls.clone(),
            })
            .collect();
        fragments.extend(module_fragments(product, product.modules())?);

        let hardware_type = product
            .programming_options()
            .hardware_type()
            .map(|authored| {
                base64::engine::general_purpose::STANDARD
                    .decode(authored)
                    .map_err(|error| ProviderError::ProductData(format!("the program's hardware type: {error}")))
            })
            .transpose()?;

        let decode = |authored: &str, what: &str| {
            base64::engine::general_purpose::STANDARD
                .decode(authored)
                .map_err(|error| ProviderError::ProductData(format!("the factory {what}: {error}")))
        };
        let factory = product
            .factory_image()
            .map(|authored| {
                let image = decode(&authored.loaded_image, "image")?;
                let check_sums = authored.check_sums.as_deref().map(|sums| decode(sums, "checksums")).transpose()?;
                crate::factory::FactoryImage::decode(&image, check_sums.as_deref())
                    .map(std::sync::Arc::new)
                    .map_err(|error| ProviderError::ProductData(error.to_string()))
            })
            .transpose()?;

        Ok(Self {
            id: product.id().to_owned(),
            identity: product.application_identity(),
            mask_version: crate::profile::master_data_mask_id(product.mask_version_id()).to_owned(),
            load_style: product.load_procedure_style(),
            fragments,
            segments,
            fixups,
            tables,
            declared_objects: product.com_object_numbers().to_vec(),
            options: product.programming_options().clone(),
            not_loadable_message: product
                .programming_options()
                .not_loadable_message_ref()
                .and_then(|message| product.message_text(message))
                .map(str::to_owned),
            messages: product.messages().clone(),
            compare_excluded,
            coupler_capabilities: product.coupler_capabilities().to_vec(),
            hardware_type,
            factory,
            parameters: Vec::new(),
        })
    }
}

/// Where a product segment lies: absolute segments at their address in
/// standard memory (also those declared as user memory), relative segments
/// in the allocation of their load state machine.
pub(super) fn segment_location(product: &ProductData, segment: &Segment) -> Result<ResourceLocation, ProviderError> {
    if let Some(address) = segment.address {
        return Ok(ResourceLocation::standard_memory(address));
    }

    let machine = segment.load_state_machine.ok_or_else(|| {
        ProviderError::ProductData(format!(
            "segment {} has neither an absolute address nor a load state machine",
            segment.id
        ))
    })?;
    let offset = product.relative_segment_offset(&segment.id).ok_or_else(|| {
        ProviderError::ProductData(format!("relative segment {} has no allocation offset", segment.id))
    })?;

    Ok(ResourceLocation::relative_memory(u16::from(machine), offset))
}

// ================================================================================
// Module procedure instantiation
// ================================================================================

// A module definition's procedures address interface objects and property
// elements relative to arguments (`BaseObjIdx`, `BaseOccurrence`,
// `BaseStartElement`). Each active instance gets a copy with the argument
// values added in. The arguments already include allocator arithmetic; the
// roster order is the instances' order.

pub(super) fn module_fragments(
    product: &ProductData,
    modules: &[MaterializedModule],
) -> Result<Vec<Fragment>, ProviderError> {
    let mut fragments = Vec::new();
    let mut instances = BTreeSet::new();

    for module in modules {
        if !instances.insert(&module.instance_id) {
            return Err(ProviderError::ProductData(format!("duplicate module instance {}", module.instance_id)));
        }

        let authored = product.module_load_procedures(&module.definition_id).ok_or_else(|| {
            ProviderError::ProductData(format!(
                "unknown module definition {} for {}",
                module.definition_id, module.instance_id
            ))
        })?;

        let mut merge_ids = BTreeSet::new();
        for procedure in authored {
            let merge_id = procedure
                .merge_id
                .ok_or_else(|| ProviderError::ProductData("module procedure requires MergeId".to_owned()))?;
            if !merge_ids.insert(merge_id) {
                return Err(ProviderError::ProductData(format!(
                    "duplicate module MergeId {merge_id} in {}",
                    module.definition_id
                )));
            }

            let mut controls = procedure.controls.clone();
            relocate_module_controls(product, module, &mut controls)?;
            fragments.push(Fragment {
                merge_id: Some(merge_id),
                module_instance: Some(module.instance_id.clone()),
                controls,
            });
        }
    }

    Ok(fragments)
}

/// Add one module instance's arguments to the base-relative addresses of
/// `controls`.
pub fn relocate_module_controls(
    product: &ProductData,
    module: &MaterializedModule,
    controls: &mut [LoadControl],
) -> Result<(), ProviderError> {
    for control in controls {
        macro_rules! object {
            ($value:expr) => {
                relocate_object(
                    product,
                    module,
                    &mut $value.obj_idx,
                    &mut $value.occurrence,
                    &mut $value.base_obj_idx,
                    &mut $value.base_occurrence,
                )?
            };
        }
        macro_rules! start_element {
            ($value:expr) => {
                if let Some(argument) = $value.base_start_element.take() {
                    let relative = u32::from($value.start_element.unwrap_or(1));
                    $value.start_element =
                        Some(argument_base(product, module, &argument, relative, u32::from(u16::MAX))? as u16);
                }
            };
        }

        match control {
            LoadControl::LdCtrlWriteProp(value) => {
                object!(value);
                start_element!(value);
            }
            LoadControl::LdCtrlCompareProp(value) => {
                object!(value);
                start_element!(value);
            }
            LoadControl::LdCtrlInvokeFunctionProp(value) => object!(value),
            LoadControl::LdCtrlReadFunctionProp(value) => object!(value),
            // A module choice tests the parameter of one concrete instance,
            // but selectors are keyed by plain ParameterRef ID, so a lookup
            // could silently test another instance or the root program.
            // TODO: carry instance-qualified selectors before admitting
            // conditional module fragments.
            LoadControl::Choose(_) => {
                return Err(ProviderError::Unsupported(format!(
                    "module {} has a conditional load procedure; instance-aware parameter selection is unsupported",
                    module.instance_id
                )));
            }
            LoadControl::LdCtrlDelay(_)
            | LoadControl::LdCtrlProgressText(_)
            | LoadControl::LdCtrlDeclarePropDesc(_)
            | LoadControl::LdCtrlMerge(_) => {}
            _ => {
                return Err(ProviderError::ProductData(format!(
                    "module {} uses a control outside the module procedure vocabulary",
                    module.instance_id
                )));
            }
        }
    }

    Ok(())
}

fn relocate_object(
    product: &ProductData,
    module: &MaterializedModule,
    index: &mut Option<u8>,
    occurrence: &mut Option<u16>,
    index_base: &mut Option<String>,
    occurrence_base: &mut Option<String>,
) -> Result<(), ProviderError> {
    if let Some(argument) = index_base.take() {
        let relative = u32::from(index.unwrap_or(0));
        *index = Some(argument_base(product, module, &argument, relative, u32::from(u8::MAX))? as u8);
    }

    if let Some(argument) = occurrence_base.take() {
        let relative = u32::from(occurrence.unwrap_or(0));
        *occurrence = Some(argument_base(product, module, &argument, relative, u32::from(u16::MAX))? as u16);
    }

    Ok(())
}

/// `relative` plus the numeric value of the instance's `argument`, which
/// must not exceed `maximum`.
fn argument_base(
    product: &ProductData,
    module: &MaterializedModule,
    argument: &str,
    relative: u32,
    maximum: u32,
) -> Result<u32, ProviderError> {
    let value =
        product.module_argument_name(&module.definition_id, argument).and_then(|name| module.arguments.get(name));

    let Some(MaterializedModuleArgument::Numeric(value)) = value else {
        return Err(ProviderError::ProductData(format!(
            "module {} requires numeric argument {argument}",
            module.instance_id
        )));
    };

    u32::try_from(*value)
        .ok()
        .and_then(|value| value.checked_add(relative))
        .filter(|value| *value <= maximum)
        .ok_or_else(|| {
            ProviderError::ProductData(format!(
                "module {} argument {argument} exceeds its control address range",
                module.instance_id
            ))
        })
}
