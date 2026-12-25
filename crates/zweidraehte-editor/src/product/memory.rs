//! Show the download builder's image of the edited device, with parameter
//! labels projected onto it. The editor owns labels and clipping;
//! the product's evaluation owns parameter geometry, and the builder owns
//! placement.
//!
//! Beside the image the device should hold, the view shows the one the
//! project has on record from the device's last download, where it has
//! one: each byte's recorded value, and whether a download would change
//! it. That is what a partial download writes.

use std::path::Path;

use super::ProductEditor;
use crate::error_message;
use zweidraehte_commissioning::{DownloadBuild, MaterializedDevice, product_object_flags};
use zweidraehte_download::provider::ProgramSegment;
use zweidraehte_download::provider::{
    InstallationConfiguration, MembershipRole as ClientMembershipRole, ObjectMembership as ClientObjectMembership,
    ResolvedKeyMaterial,
};
use zweidraehte_download::state::DeviceProgrammingState;
use zweidraehte_download::{AddressSpace, Image, ResourceLocation};
use zweidraehte_ets_files::product::ParameterLocation;
use zweidraehte_ets_files::runtime::configuration::ObjectSetting;
use zweidraehte_ets_files::schema::ModuleDef;
use zweidraehte_project::{MutableProjectState, ProjectDevice, ProjectDeviceId, ProjectStore};

/// The project device a product's previews belong to.
#[derive(Debug, Clone, Copy)]
pub struct PreviewContext<'a> {
    pub project_path: &'a Path,
    pub device: &'a ProjectDevice,
}

/// The editor's device and the project facts its previews consult.
pub(super) struct PreviewTarget {
    pub(super) device: MaterializedDevice,
    pub(super) id: ProjectDeviceId,
    pub(super) state: Option<MutableProjectState>,
    /// The image the project has on record from the device's last
    /// download; `None` without a record, or where its files are not the
    /// ones the record names.
    pub(super) recorded: Option<Image>,
}

#[derive(Debug)]
pub(super) struct ConfigurationPreview {
    build: DownloadBuild,
    annotations: ParameterAnnotations,
    recorded: Option<Image>,
}

/// A parsed memory segment for display in the hex view.
#[derive(Debug, Clone)]
pub struct MemorySegment {
    /// Segment ID from XML
    pub id: String,
    /// Where the segment starts; its `start` is [`Self::address`].
    pub placement: ResourceLocation,
    /// Start address (for absolute) or offset (for relative)
    pub address: u32,
    /// Size in bytes (declared size)
    pub size: u32,
    /// Memory type (RAM, EEPROM, etc.) - optional for absolute segments
    pub memory_type: Option<String>,
    /// Raw byte data decoded from base64
    pub data: Vec<u8>,
    /// Desired writable bits; zero masks identify unowned reserved bytes.
    pub mask: Vec<u8>,
    /// Parameter annotations: regions occupied by parameters
    pub annotations: Vec<MemoryAnnotation>,
    /// Byte offset → index into `annotations` (`u32::MAX` = none), one
    /// entry per byte of `data`. The hex view queries an annotation for
    /// every visible cell every frame; with tens of thousands of
    /// annotations in one segment a linear scan per cell dominates the
    /// frame time, so the lookup is precomputed here at rebuild time.
    pub annotation_index: Vec<u32>,
    /// What the project has on record for each byte of `data`, and the
    /// bits of it the record holds; a zero mask is a byte not on record.
    pub recorded: Vec<u8>,
    pub recorded_mask: Vec<u8>,
}

/// How a byte the device should hold compares with the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// The record holds every bit the image defines, with the same value.
    Same,
    /// The record holds another value: a download changes the byte.
    Changed,
    /// The record lacks bits the image defines: a download writes them.
    Missing,
}

impl MemorySegment {
    /// How the byte at `offset` compares with the record; `None` for a
    /// byte the image does not define.
    pub fn compared(&self, offset: usize) -> Option<Recorded> {
        let mask = *self.mask.get(offset)?;
        if mask == 0 {
            return None;
        }

        let held = self.recorded_mask.get(offset).copied().unwrap_or(0);
        let recorded = self.recorded.get(offset).copied().unwrap_or(0);

        Some(if (self.data[offset] ^ recorded) & mask & held != 0 {
            Recorded::Changed
        } else if mask & !held != 0 {
            Recorded::Missing
        } else {
            Recorded::Same
        })
    }

    /// This segment with the bytes of `image` in place of the recorded ones.
    pub fn compared_with(&self, image: &Image) -> Self {
        let mut compared = self.clone();
        compared.record(image);

        compared
    }

    /// How many bytes a download would write: those that are not on
    /// record as the image defines them.
    pub fn differing(&self) -> usize {
        (0..self.data.len())
            .filter(|offset| matches!(self.compared(*offset), Some(Recorded::Changed | Recorded::Missing)))
            .count()
    }

    /// Lay what `image` records over this segment's bytes.
    pub(super) fn record(&mut self, image: &Image) {
        self.recorded = vec![0; self.data.len()];
        self.recorded_mask = vec![0; self.data.len()];

        let start = u64::from(self.placement.start());
        let end = start + self.data.len() as u64;

        for segment in image.segments().iter().filter(|segment| segment.location().same_address_space(&self.placement))
        {
            let from = u64::from(segment.location().start());

            for (index, value) in segment.data().iter().enumerate() {
                let address = from + index as u64;

                if (start..end).contains(&address) {
                    let offset = (address - start) as usize;
                    self.recorded[offset] = *value;

                    // An unmasked segment holds every bit.
                    self.recorded_mask[offset] = segment.mask().map_or(0xFF, |mask| mask[index]);
                }
            }
        }
    }

    pub fn location_label(&self) -> String {
        let space = image_space_label(&self.placement);
        format!("{space} +0x{:04X}", self.address)
    }
}

/// Human-readable name of the address space `location` lies in.
pub(super) fn image_space_label(location: &ResourceLocation) -> String {
    let object = location.object();
    let property = location.property_id();

    match location.space() {
        AddressSpace::None => "no location".to_owned(),
        AddressSpace::StandardMemory => "memory".to_owned(),
        AddressSpace::UserMemory => "user memory".to_owned(),
        AddressSpace::SystemProperty => format!("object index {object}, PID {property}"),
        AddressSpace::AppProperty => format!("application object {object}, PID {property}"),
        AddressSpace::Property => {
            format!("object type {object}, occurrence {}, PID {property}", location.occurrence())
        }
        AddressSpace::RelativeMemory => format!("relative to load state machine {object}"),
        AddressSpace::RelativeMemoryByObjectType => {
            format!("relative to object type {object}, occurrence {}", location.occurrence())
        }
        AddressSpace::Pointer => format!("pointer {}", location.pointer_resource()),
        AddressSpace::LcSlaveMemory => "coupler slave".to_owned(),
        AddressSpace::LcFilterMemory => "coupler filter".to_owned(),
        AddressSpace::Adc => "ADC".to_owned(),
        AddressSpace::Constant => "constant".to_owned(),
    }
}

/// Annotation for a memory region occupied by a parameter.
#[derive(Debug, Clone)]
pub struct MemoryAnnotation {
    /// Byte offset within the segment
    pub offset: u32,
    /// Bit offset (0-7)
    pub bit_offset: u8,
    /// Parameter name for display
    pub name: String,
    /// Size in bits
    pub size_bits: u16,
    /// Parameter ID for linking
    pub param_id: String,
}

#[derive(Debug)]
pub(super) struct ParameterAnnotations(Vec<(ResourceLocation, MemoryAnnotation)>);

impl ParameterAnnotations {
    pub(super) fn new(parameters: &[(ParameterLocation, String)], segments: &[ProgramSegment]) -> Self {
        Self(
            parameters
                .iter()
                .filter_map(|(parameter, name)| {
                    // Parameters without a known width or a program segment have no
                    // memory span to display. Inventing a byte would mislabel the image.
                    if parameter.size_bits == 0 {
                        return None;
                    }

                    let segment = segments.iter().find(|segment| segment.id == parameter.code_segment)?;
                    let start = segment.location.start().checked_add(parameter.offset)?;

                    Some((segment.location.with_start(start), MemoryAnnotation {
                        offset: 0,
                        bit_offset: parameter.bit_offset,
                        size_bits: parameter.size_bits,
                        name: name.clone(),
                        param_id: parameter.id.clone(),
                    }))
                })
                .collect(),
        )
    }

    pub(super) fn for_region(&self, location: &ResourceLocation, length: u32) -> Vec<MemoryAnnotation> {
        let start = u64::from(location.start()) * 8;
        let end = start + u64::from(length) * 8;
        let mut annotations: Vec<_> = self
            .0
            .iter()
            .filter_map(|(source, annotation)| {
                if !source.same_address_space(location) {
                    return None;
                }

                let source_start = u64::from(source.start()) * 8 + u64::from(annotation.bit_offset);
                let source_end = source_start + u64::from(annotation.size_bits);
                let overlap_start = start.max(source_start);

                let overlap_end = end.min(source_end);
                if overlap_start >= overlap_end {
                    return None;
                }

                let relative = overlap_start - start;

                Some(MemoryAnnotation {
                    offset: (relative / 8) as u32,
                    bit_offset: (relative % 8) as u8,
                    size_bits: (overlap_end - overlap_start) as u16,
                    ..annotation.clone()
                })
            })
            .collect();
        annotations.sort_by_key(|annotation| (annotation.offset, annotation.bit_offset));

        annotations
    }
}

impl MemorySegment {
    pub(super) fn rebuild_annotation_index(&mut self) {
        self.annotation_index = vec![u32::MAX; self.data.len()];
        for (index, annotation) in self.annotations.iter().enumerate() {
            let start = annotation.offset as usize;
            let end = (start + (usize::from(annotation.bit_offset) + usize::from(annotation.size_bits)).div_ceil(8))
                .min(self.data.len());
            for slot in self.annotation_index.get_mut(start..end).unwrap_or_default() {
                if *slot == u32::MAX {
                    *slot = index as u32;
                }
            }
        }
    }
}

/// The segments of the image in `build`, by their address, with the
/// parameters in them and compared with the image on record.
pub(super) fn memory_segments(
    build: &DownloadBuild,
    annotations: &ParameterAnnotations,
    recorded: Option<&Image>,
) -> Vec<MemorySegment> {
    let programs = || build.device.applications.iter().flat_map(|application| &application.segments);
    let segments = build.build.image.iter().flat_map(|image| image.segments());

    let mut segments: Vec<_> = segments
        .map(|segment| {
            let location = *segment.location();
            let size = segment.size();
            let program = programs().find(|program| program.location == location);

            let mut shown = MemorySegment {
                id: program.map_or_else(|| image_space_label(&location), |program| program.id.clone()),
                placement: location,
                address: location.start(),
                size,
                memory_type: program.and_then(|program| program.memory_type.clone()),
                data: segment.data().to_vec(),
                // An unmasked segment defines every bit.
                mask: segment.mask().map_or_else(|| vec![0xFF; segment.data().len()], <[u8]>::to_vec),
                annotations: annotations.for_region(&location, size),
                annotation_index: Vec::new(),
                recorded: Vec::new(),
                recorded_mask: Vec::new(),
            };
            shown.rebuild_annotation_index();

            // Without a record there is nothing to compare with, which is
            // not the same as a record that holds none of a segment's bytes.
            if let Some(recorded) = recorded {
                shown.record(recorded);
            }

            shown
        })
        .collect();
    segments.sort_by_key(|segment| segment.placement);

    segments
}

/// The image the project has on record of the last download of `id`.
///
/// The record names its image by the hashes of its files; it comes back only
/// with exactly those. Keys are not needed to read it.
pub(crate) fn recorded_image(store: &ProjectStore, id: &ProjectDeviceId) -> Option<Image> {
    let record = store.state()?.programming(id.as_str())?;
    let state = DeviceProgrammingState::from_record(record, |_| None, |name| store.device_image(id.as_str(), name));

    state.differential.map(|differential| differential.image)
}

impl ProductEditor {
    /// Rebuild memory segments from the builder's full-download image.
    pub(super) fn rebuild_memory_segments(&mut self, context: Option<PreviewContext<'_>>) {
        self.memory_stale = false;
        self.view.memory_segments.clear();
        self.view.memory_message = None;
        self.view.memory_recorded = false;

        let preview = match self.configuration_preview(context) {
            Ok(preview) => preview,
            Err(error) => {
                self.view.memory_message = Some(format!("Cannot build configuration preview: {error}"));

                return;
            }
        };

        self.view.memory_recorded = preview.recorded.is_some();
        self.view.memory_segments = memory_segments(&preview.build, &preview.annotations, preview.recorded.as_ref());
    }

    /// Materialize the editor's device as a download from its project would,
    /// with the project identity and durable state every preview consults.
    pub(super) fn preview_target(&self, context: Option<PreviewContext<'_>>) -> Result<PreviewTarget, String> {
        let object_settings: Vec<_> = self
            .view
            .object_flag_overrides
            .iter()
            .map(|(&com_object, &flags)| ObjectSetting { com_object, flags: product_object_flags(flags) })
            .collect();

        let authored_device = context.map(|context| context.device);
        // What is shown of a device without an address is what a load would
        // write, whichever address it gets.
        let address = authored_device
            .and_then(|device| device.address)
            .unwrap_or(zweidraehte_proto::address::IndividualAddress::new(1, 1, 1));
        let serial_number = authored_device.and_then(|device| device.serial);
        let object_memberships = self
            .view
            .device
            .all_bindings()
            .flat_map(|(com_object, bindings)| {
                bindings.iter().map(move |binding| ClientObjectMembership {
                    group_address: binding.group_address,
                    com_object,
                    role: if binding.is_sending {
                        ClientMembershipRole::Primary
                    } else {
                        ClientMembershipRole::Additional
                    },
                })
            })
            .collect();

        let mut base = InstallationConfiguration::new(address);
        base.object_memberships = object_memberships;
        base.max_apdu = authored_device.and_then(|device| device.max_apdu);

        // Project keys are intentionally absent from UI memory. The preview
        // redacts Security IO key spans when a caller supplies them; this
        // product view compiles the ordinary application image.
        base.security.serial_number = serial_number;

        let evaluated = self.view.device.evaluate(&object_settings).map_err(|error| error.to_string())?;
        let resolved = MaterializedDevice::from_evaluated(evaluated, base).map_err(|error| error.to_string())?;

        // The editor bound its product to the selected Master Data when it
        // was prepared, so the resolved device already carries that document.
        let keys = serial_number.map_or_else(ResolvedKeyMaterial::default, |serial| {
            ResolvedKeyMaterial::default().with_serial_number(serial)
        });
        let device = resolved.into_keyed(keys);

        // A project device may have been programmed before. Its deployment
        // record holds the target facts Master Data cannot tell, so previews
        // read the durable state at every rebuild: a download by this editor
        // or any other tool is reflected on the next one. A standalone
        // product has no project, hence no deployment evidence to consult.
        let id = context.map_or_else(
            || ProjectDeviceId::new("standalone-product").expect("literal is an identifier"),
            |context| context.device.id.clone(),
        );

        let (state, recorded) = match context {
            Some(context) => {
                let store = ProjectStore::open(context.project_path)
                    .map_err(|error| format!("opening project state: {error}"))?;
                let state = store.state().cloned();

                let recorded = recorded_image(&store, &id);

                (state, recorded)
            }
            None => (None, None),
        };

        Ok(PreviewTarget { device, id, state, recorded })
    }

    pub(super) fn configuration_preview(
        &self,
        context: Option<PreviewContext<'_>>,
    ) -> Result<ConfigurationPreview, String> {
        let PreviewTarget { device, id, state, recorded } = self.preview_target(context)?;
        let parameters = device
            .product()
            .parameters()
            .iter()
            .map(|location| (location.clone(), self.parameter_label(&location.id)))
            .collect::<Vec<(ParameterLocation, String)>>();
        let build = device.download_build(&id, state.as_ref()).map_err(|error| error_message(&error))?;
        let segments: Vec<ProgramSegment> =
            build.device.applications.iter().flat_map(|application| application.segments.clone()).collect();

        let annotations = ParameterAnnotations::new(&parameters, &segments);

        Ok(ConfigurationPreview { build, annotations, recorded })
    }

    /// What the product calls the parameter `id`, with the module instance
    /// it belongs to. One that is not meant to be shown has no text and goes
    /// by its internal name, and one the product does not have by `id`.
    pub fn parameter_label(&self, id: &str) -> String {
        let Some(description) = self.view.device.parameter_description(id) else { return id.to_owned() };
        let text = if description.text.trim().is_empty() { &description.info.name } else { description.text };
        let Some(module) = description.module else { return self.view.device.interpolate_text(text) };

        let instance = self
            .view
            .device
            .get_module_def(&module.module_def_id)
            .map(|definition| self.build_module_instance_label(module, definition))
            .unwrap_or_else(|| module.instance_id.clone());

        format!("[{instance}] {}", self.view.device.interpolate_module_text(text, module))
    }

    /// Build a display label for a module instance.
    /// Tries to find a channel number or similar identifier from the module arguments.
    /// Falls back to the module definition name if no identifier is found.
    pub(super) fn build_module_instance_label(
        &self,
        expanded: &zweidraehte_ets_files::runtime::model::ExpandedModule,
        module_def: &ModuleDef,
    ) -> String {
        // Try to find a channel/instance number argument (commonly named ChNo, Channel, ChannelNo, etc.)
        let channel_arg = module_def.arguments.as_ref().and_then(|args| {
            args.arguments.iter().find(|a| {
                let name_lower = a.name.to_lowercase();
                name_lower.contains("ch") || name_lower.contains("channel") || name_lower.contains("instance")
            })
        });

        if let Some(arg_def) = channel_arg
            && let Some(zweidraehte_ets_files::runtime::model::ModuleArgValue::Numeric(val)) =
                expanded.args.get(&arg_def.name)
        {
            // Use module name with channel number, e.g., "Ch1" or "DimmerChannel 1"
            return format!("Ch{}", val);
        }

        // Fallback: use interpolated module name if available
        if let Some(name) = &expanded.name {
            // The name might contain templates like "{{ChNo}}" - try to interpolate
            let interpolated = self.view.device.interpolate_module_text(name, expanded);
            if !interpolated.is_empty() && interpolated != *name {
                return interpolated;
            }
        }

        // Final fallback: use module definition name
        module_def.name.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_segment_is_compared_with_the_image_on_record_bit_by_bit() {
        use zweidraehte_download::Segment;

        // Eight bytes at 1000h; the image leaves byte 7 undefined.
        let mut segment = MemorySegment {
            id: "parameters".into(),
            placement: ResourceLocation::standard_memory(0x1000),
            address: 0x1000,
            size: 8,
            memory_type: None,
            data: vec![0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17],
            mask: vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00],
            annotations: vec![],
            annotation_index: vec![],
            recorded: vec![],
            recorded_mask: vec![],
        };

        // The record starts two bytes earlier and ends at 1005h: it holds
        // byte 1 otherwise, byte 2 only in its low half (where it agrees),
        // byte 3 only in its high half (where it does not), and nothing
        // of bytes 6 and 7. Another address space is not this segment's.
        let mut image = Image::new();
        let recorded = vec![0xEE, 0xEE, 0x10, 0xA1, 0x02, 0x23, 0x14, 0x15];
        let mask = vec![0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0xF0, 0xFF, 0xFF];
        image.merge(Segment::new(ResourceLocation::standard_memory(0x0FFE), recorded, Some(mask)).expect("fixture"));
        image.merge(Segment::unmasked(ResourceLocation::memory(AddressSpace::UserMemory, 0x1006), vec![0x16, 0x17]));
        segment.record(&image);

        let compared: Vec<_> = (0..8).map(|offset| segment.compared(offset)).collect();

        assert_eq!(compared, [
            Some(Recorded::Same),
            Some(Recorded::Changed),
            Some(Recorded::Missing),
            Some(Recorded::Changed),
            Some(Recorded::Same),
            Some(Recorded::Same),
            Some(Recorded::Missing),
            None,
        ]);
        assert_eq!(segment.differing(), 4);
        assert_eq!((segment.recorded[1], segment.recorded_mask[6]), (0xA1, 0));
    }

    #[test]
    fn annotations_follow_native_placement_and_clip_across_region_boundaries() {
        let locations = vec![(
            ParameterLocation {
                id: "channel::level".into(),
                code_segment: "parameters".into(),
                offset: 2,
                bit_offset: 6,
                size_bits: 12,
                legacy_patch_always: false,
                seeds_default: true,
                byte_ordered: true,
            },
            "[Kanal 1] Helligkeit".into(),
        )];

        let program = ProgramSegment {
            id: "parameters".into(),
            location: ResourceLocation::standard_memory(0x1000),
            data: vec![0; 16],
            mask: vec![0xFF; 16],
            memory_type: None,
        };
        let annotations = ParameterAnnotations::new(&locations, &[program]);

        let whole = annotations.for_region(&ResourceLocation::standard_memory(0x1000), 16);
        assert_eq!((whole[0].offset, whole[0].bit_offset, whole[0].size_bits), (2, 6, 12));
        assert_eq!(whole[0].name, "[Kanal 1] Helligkeit");
        assert_eq!(whole[0].param_id, "channel::level");

        let left = annotations.for_region(&ResourceLocation::standard_memory(0x1000), 3);
        assert_eq!((left[0].offset, left[0].bit_offset, left[0].size_bits), (2, 6, 2));

        let right = annotations.for_region(&ResourceLocation::standard_memory(0x1003), 2);
        assert_eq!((right[0].offset, right[0].bit_offset, right[0].size_bits), (0, 0, 10));
        assert!(annotations.for_region(&ResourceLocation::memory(AddressSpace::UserMemory, 0x1000), 16).is_empty());
        assert!(annotations.for_region(&ResourceLocation::standard_memory(0x1005), 1).is_empty());

        let mut segment = MemorySegment {
            id: "parameters".into(),
            placement: ResourceLocation::standard_memory(0x1000),
            address: 0x1000,
            size: 16,
            memory_type: None,
            data: vec![0; 16],
            mask: vec![0; 16],
            annotations: whole,
            annotation_index: vec![],
            recorded: vec![],
            recorded_mask: vec![],
        };
        segment.rebuild_annotation_index();

        assert_eq!(&segment.annotation_index[..6], &[u32::MAX, u32::MAX, 0, 0, 0, u32::MAX]);
    }
}
