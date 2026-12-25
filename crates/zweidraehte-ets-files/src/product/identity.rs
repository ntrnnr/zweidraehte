//! Explicit product identity schema, independent of diagnostic formatting.

use super::*;
use core::result::Result;
use serde::{Serialize, Serializer, ser::SerializeMap};

impl ProductData {
    /// Borrow the programming identity as a serializable value.
    ///
    /// Binary restrictions use version 4 to retain null-storage semantics.
    /// Other products retain their version-3 encoding and fingerprints.
    ///
    /// The client hashes canonical JSON of this inventory. Arrays retain source
    /// order; object keys are canonicalized by the encoder. Master Data has its
    /// own exact-document identity. Tool/author labels are diagnostic provenance
    /// and are excluded; project values and credentials never enter this view.
    /// Changing its encoding requires a new fingerprint and evidence version.
    pub fn programming_identity(&self) -> impl Serialize + '_ {
        ProductIdentity(self)
    }
}

struct ProductIdentity<'a>(&'a ProductData);
struct OptionsIdentity<'a>(&'a ProductProgrammingOptions);
struct RelationIdentity<'a>(&'a ApplicationProgramRelationIdentity);

// Explicit field lists keep the schema reviewable. Exhaustive destructuring
// below forces new product fields to be classified instead of silently omitted.
macro_rules! fields {
    ($map:ident, $($field:ident),+ $(,)?) => {
        $($map.serialize_entry(stringify!($field), $field)?;)+
    };
}

impl Serialize for ProductIdentity<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let ProductData {
            id,
            mask_version_id,
            mask_version: _,
            schema_provenance,
            master_data: _,
            // Only the selected catalog shapes compilation, with its own identity.
            package_master_data: _,
            programming_options,
            application_program_2,
            secondary_application,
            // Hardware without an individual address is refused before any
            // compilation; it never shapes an image this identity describes.
            hardware_individual_address: _,
            // A repeater shapes the power-line configuration byte only
            // through the installation's topology, which carries it.
            hardware_power_line_repeater: _,
            // So does hardware that can retransmit RF frames: the topology
            // says what the device is told.
            hardware_rf_retransmitter: _,
            // Whether the hardware has an IP side decides only whether a
            // project gives the device an IP configuration, which the
            // installation's topology carries.
            hardware_ip_enabled: _,
            hardware_rf,
            coupler_capabilities,
            factory_image,
            load_procedure_style,
            application_identity,
            supports_data_secure,
            max_security_individual_address_entries,
            max_security_group_key_table_entries,
            max_security_p2p_key_table_entries,
            bus_interfaces,
            // Messages only name progress and error texts for the operator;
            // they never reach the device.
            messages: _,
            // What a comparison leaves out says how a device is read back,
            // not what is loaded into it.
            compare_exclusions: _,
            segments,
            relative_segment_offsets,
            load_procedures,
            com_objects,
            com_object_numbers,
            parameters,
            module_definitions,
            parameter_widths,
            byte_unordered_types,
            raw_data_parameter_max_sizes,
            binary_restriction_parameters,
            // Which values a user may change on the device says what a
            // comparison overlooks, not what a download writes.
            customer_adjustable_parameters: _,
            // This says how a value is read back.
            parameter_types: _,
            resolved_module_parameter_ids,
            // The roster's effect on storage is in `parameters` and the
            // resolved IDs above; its procedures are hashed with the device.
            resolved_modules: _,
            property_parameters,
            address_table_segment,
            address_table_offset,
            address_table_max_entries,
            association_table_segment,
            association_table_offset,
            association_table_max_entries,
            com_object_table_segment,
            com_object_table_offset,
            fixups,
            dynamic_table_management,
        } = self.0;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("version", &if binary_restriction_parameters.is_empty() { 3u8 } else { 4u8 })?;
        fields!(
            map,
            id,
            mask_version_id,
            supports_data_secure,
            max_security_individual_address_entries,
            max_security_group_key_table_entries,
            max_security_p2p_key_table_entries,
            bus_interfaces,
            relative_segment_offsets,
            load_procedures,
            com_object_numbers,
            parameter_widths,
            resolved_module_parameter_ids,
            address_table_segment,
            address_table_offset,
            address_table_max_entries,
            association_table_segment,
            association_table_offset,
            association_table_max_entries,
            com_object_table_segment,
            com_object_table_offset,
            dynamic_table_management
        );

        // Numeric MaskVersion is derived from mask_version_id. Retain namespace
        // authority and effective schema defaults, not creation-tool labels.
        let source = schema_provenance.schema_version_source.map(|source| match source {
            ProductSchemaVersionSource::DocumentNamespace => "document_namespace",
            ProductSchemaVersionSource::ExplicitBinding => "explicit_binding",
        });
        map.serialize_entry("schema", &(&schema_provenance.namespace, schema_provenance.schema_version, source))?;

        // They shape a coupler's load procedure. Left out where there are
        // none, so that every other product keeps the identity it had.
        if !coupler_capabilities.is_empty() {
            map.serialize_entry("coupler_capabilities", coupler_capabilities)?;
        }

        // An RF Multi program and an RF Multi device get writes in their
        // load procedure that no other product has. Left out for every
        // other product, as above: how such hardware receives decides
        // what a task sends before it talks to the device, and nothing of
        // what is loaded.
        if let Some(rf) = hardware_rf.filter(|rf| rf.multi_program || rf.is_multi_device()) {
            map.serialize_entry("rf", &rf)?;
        }

        // It is the background of what a download builds and decides what
        // one leaves out. Left out where there is none, as above.
        if let Some(crate::schema::FactoryImage { loaded_image, check_sums }) = factory_image {
            map.serialize_entry("factory_image", &(loaded_image, check_sums))?;
        }

        map.serialize_entry("programming_options", &OptionsIdentity(programming_options))?;
        map.serialize_entry("load_procedure_style", &match load_procedure_style {
            LoadProcedureStyle::Default => "default",
            LoadProcedureStyle::Product => "product",
            LoadProcedureStyle::Merged => "merged",
        })?;

        let ApplicationIdentity { application_id, pei_type } = application_identity;
        map.serialize_entry("application_identity", &(application_id, pei_type))?;

        let (state, relation, secondary) = match application_program_2 {
            ApplicationProgram2Binding::Unbound => ("unbound", None, None),
            ApplicationProgram2Binding::Absent { relation } => ("absent", Some(RelationIdentity(relation)), None),
            ApplicationProgram2Binding::Present { relation, application_program_id } => {
                ("present", Some(RelationIdentity(relation)), Some(application_program_id))
            }
        };

        map.serialize_entry("application_program_2", &(state, relation, secondary))?;

        // A bound secondary PEI Program compiles into the same download. The
        // entry is absent without one, so other fingerprints are unchanged.
        if let Some(secondary) = secondary_application {
            map.serialize_entry("secondary_application", &ProductIdentity(secondary))?;
        }

        // Geometry records are fixed-order arrays; their positional schema is
        // specified in docs/PRODUCT_FINGERPRINT.md alongside the named fields.
        let segments: Vec<_> = segments
            .iter()
            .map(|Segment { id, address, size, memory_type, user_memory, load_state_machine, data, mask }| {
                (id, address, size, memory_type, user_memory, load_state_machine, data, mask)
            })
            .collect();
        map.serialize_entry("segments", &segments)?;
        let objects: Vec<_> = com_objects
            .iter()
            .map(|ComObjectDef { number, object_type, datapoint_type, flags }| {
                (number, u8::from(*object_type), datapoint_type, flags.to_byte())
            })
            .collect();
        map.serialize_entry("com_objects", &objects)?;
        let parameters: Vec<_> = parameters
            .iter()
            .map(
                |ParameterLocation {
                     id,
                     code_segment,
                     offset,
                     bit_offset,
                     size_bits,
                     legacy_patch_always,
                     seeds_default,
                     byte_ordered: _,
                 }| {
                    (id, code_segment, offset, bit_offset, size_bits, legacy_patch_always, seeds_default)
                },
            )
            .collect();
        map.serialize_entry("parameters", &parameters)?;
        let properties: Vec<_> = property_parameters
            .iter()
            .map(
                |PropertyParameterLocation {
                     id,
                     object,
                     property_id,
                     offset,
                     bit_offset,
                     size_bits,
                     legacy_patch_always,
                     byte_ordered: _,
                 }| {
                    let object = match *object {
                        PropertyObject::Index(index) => (0u8, u16::from(index), None),
                        PropertyObject::Type { object_type, occurrence } => (1, u16::from(object_type), occurrence),
                    };
                    (id, object, property_id, offset, bit_offset, size_bits, legacy_patch_always)
                },
            )
            .collect();
        map.serialize_entry("property_parameters", &properties)?;
        // Raw values have variable payload widths but different image framing
        // from other byte-valued parameters. Retain that semantic distinction;
        // products without raw parameters keep their existing identity bytes.
        if !raw_data_parameter_max_sizes.is_empty() {
            map.serialize_entry("raw_data_parameter_max_sizes", raw_data_parameter_max_sizes)?;
        }
        if !binary_restriction_parameters.is_empty() {
            map.serialize_entry("binary_restriction_parameters", binary_restriction_parameters)?;
        }
        // Which values keep their byte sequence matters only under a
        // little-endian byte order. The entry is absent otherwise, so
        // big-endian fingerprints are unchanged.
        if programming_options.parameter_byte_order().value == ParameterByteOrder::LittleEndian {
            let unordered: Vec<_> = self
                .0
                .parameters
                .iter()
                .filter(|location| !location.byte_ordered)
                .map(|location| &location.id)
                .chain(
                    self.0
                        .property_parameters
                        .iter()
                        .filter(|location| !location.byte_ordered)
                        .map(|location| &location.id),
                )
                .collect();
            map.serialize_entry("byte_unordered_parameters", &(unordered, byte_unordered_types))?;
        }
        let modules: BTreeMap<_, _> = module_definitions
            .iter()
            .map(|(id, ModuleGeometryDefinition { parameters, argument_names, load_procedures })| {
                (id, (parameters, argument_names, load_procedures))
            })
            .collect();
        map.serialize_entry("module_definitions", &modules)?;
        let fixups: Vec<_> = fixups
            .iter()
            .map(|FixupDef { function, code_segment, offsets }| (function, code_segment, offsets))
            .collect();
        map.serialize_entry("fixups", &fixups)?;
        map.end()
    }
}

impl Serialize for OptionsIdentity<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let ProductProgrammingOptions {
            schema_version,
            application_attributes,
            program_type,
            min_ets_version,
            replaces_versions,
            application_hash,
            dynamic_table_management,
            linkable,
            ip_config,
            additional_addresses_count,
            is_secure_enabled,
            max_user_entries,
            max_tunneling_user_entries,
            max_security_individual_address_entries,
            max_security_group_key_table_entries,
            max_security_p2p_key_table_entries,
            non_reg_relevant_data_version,
            options,
            extension,
        } = self.0;
        let mut map = serializer.serialize_map(None)?;
        fields!(
            map,
            schema_version,
            application_attributes,
            program_type,
            min_ets_version,
            replaces_versions,
            application_hash,
            dynamic_table_management,
            linkable,
            ip_config,
            additional_addresses_count,
            is_secure_enabled,
            max_user_entries,
            max_tunneling_user_entries,
            max_security_individual_address_entries,
            max_security_group_key_table_entries,
            max_security_p2p_key_table_entries,
            non_reg_relevant_data_version,
            options,
            extension
        );
        map.end()
    }
}

impl Serialize for RelationIdentity<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let ApplicationProgramRelationIdentity {
            catalog_product_id,
            catalog_item_id,
            hardware_id,
            hardware2program_id,
            application_program_id,
        } = self.0;
        let mut map = serializer.serialize_map(None)?;
        fields!(map, catalog_product_id, catalog_item_id, hardware_id, hardware2program_id, application_program_id);
        map.end()
    }
}
