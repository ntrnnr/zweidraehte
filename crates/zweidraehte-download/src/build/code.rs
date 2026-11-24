//! Tasks 3 and 4: code segments and fixups.

use std::collections::BTreeMap;

use zweidraehte_ets_files::product::LoadProcedureStyle;
use zweidraehte_ets_files::schema::LoadControl;

use super::{BuildError, Context, selector_location};
use crate::image::Segment;
use crate::location::{AddressSpace, ImageRange, ResourceLocation};
use crate::profile::ResourceName;
use zweidraehte_proto::pdt::PropertyDataType;

/// Couplers on these masks get fixed register values over their program.
const OLD_COUPLER_REGISTERS: [(u32, u8); 9] = [
    (0x10D, 0xFF),
    (0x112, 0xC3),
    (0x113, 0xC3),
    (0x114, 0xC3),
    (0x115, 0xC3),
    (0x116, 0x01),
    (0x11A, 0xFF),
    (0x11B, 0xCC),
    (0x11C, 0xFF),
];

/// Pointer resources a partial download reads before writing.
const TABLE_POINTERS: [ResourceName; 5] = [
    ResourceName::GroupAddressTablePtr,
    ResourceName::GroupAssociationTablePtr,
    ResourceName::GroupObjectTablePtr,
    ResourceName::ApplicationDataPtr,
    ResourceName::PeiprogDataPtr,
];

pub(super) fn add_code_segments(context: &mut Context<'_>) -> Result<(), BuildError> {
    if !context.application() || context.ip_configuration_only() {
        return Ok(());
    }

    // 1. The mask's configurable memory, as undefined zero canvases.
    for canvas in context.profile().memory_segments() {
        context.image.merge(canvas);
    }

    // 2. The programs' segments. A byte the product leaves undefined holds
    // zero, whatever its data says.
    for application in context.applications() {
        for segment in &application.segments {
            let mut data = segment.data.clone();

            for (byte, mask) in data.iter_mut().zip(&segment.mask) {
                if *mask == 0 {
                    *byte = 0;
                }
            }

            context.image.merge(Segment::new(segment.location, data, Some(segment.mask.clone()))?);
        }
    }

    if context.mask() & 0xFFE0 == 0x0900 {
        let range = ImageRange::new(ResourceLocation::standard_memory(0x10D), 0x11D - 0x10D);

        if let Some(index) = context.image.find_covering(&range) {
            let segment = context.image.get_mut(index).expect("found segments exist");

            for (address, value) in OLD_COUPLER_REGISTERS {
                if segment.mask().is_some() {
                    segment.set_byte(address, value)?;
                } else {
                    let offset = (address - segment.location().start()) as usize;
                    segment.data_mut()[offset] = value;
                }
            }
        }
    }

    // 3. A partial download reads the table pointers it updates.
    let partial = !context.full();

    if partial {
        for name in TABLE_POINTERS {
            let Some(resource) = context.resource(name) else { continue };

            if let Some(location) = resource.location
                && location.space() == AddressSpace::SystemProperty
                && resource.length == 4
            {
                context.image.merge(Segment::canvas(context.image_location(location), 4));
            }
        }
    }

    // 4. Property canvases for the procedure's own property data.
    if context.first().load_style != LoadProcedureStyle::Default {
        property_canvases(context);
    }

    // 5. A partial download sends only what later tasks validate; a full one
    // keeps the products' masks. Every segment ends up masked.
    for segment in context.image.iter_mut() {
        if partial && let Some(mask) = segment.mask_mut() {
            mask.fill(0);
        }

        if segment.mask().is_none() {
            let size = segment.size() as usize;
            segment.set_mask(Some(vec![0xFF; size]))?;
        }
    }

    // 6. The individual address stored in the address table is programmed
    // separately; an application download must not overwrite it.
    let address = match context.mask() & 0x0FF0 {
        0x0010 | 0x0020 => Some(0x117),
        0x0700 => Some(0x4001),
        _ => None,
    };

    if let Some(address) = address {
        let range = ImageRange::new(ResourceLocation::standard_memory(address), 2);

        if let Some(index) = context.image.find_covering(&range) {
            context.image.get_mut(index).expect("found segments exist").invalidate(address, 2)?;
        }
    }

    Ok(())
}

/// Canvases for the property data that `LoadImageProp` and `WriteProp`
/// controls address.
///
/// A PID 27 image load reserves eight bytes per element. Property writes are
/// grouped by selector, property, start and count; only writes that occur
/// once count, so repeated identical writes create no canvas. For each
/// property, the canvas runs from element 1 through the largest end element,
/// at the declared element width.
fn property_canvases(context: &mut Context<'_>) {
    let Some(procedure) = &context.procedure else { return };

    let mut stamps = Vec::new();
    let mut written = Vec::new();
    let mut writes: BTreeMap<(ResourceLocation, u16, u16), usize> = BTreeMap::new();
    let mut declarations: Vec<(ResourceLocation, &str)> = Vec::new();

    for control in procedure.controls() {
        match control.as_record() {
            Some(LoadControl::LdCtrlLoadImageProp(load)) if load.prop_id == 27 => {
                let Some(location) = selector_location(load.obj_idx, load.obj_type, load.occurrence, 27, 0) else {
                    continue;
                };

                let end = u32::from(load.start_element.unwrap_or(1)) + u32::from(load.count.unwrap_or(1)) - 1;
                stamps.push((location, end * 8));
            }
            Some(LoadControl::LdCtrlWriteProp(write)) => {
                let Some(location) =
                    selector_location(write.obj_idx, write.obj_type, write.occurrence, write.prop_id, 0)
                else {
                    continue;
                };

                let key = (location, write.start_element.unwrap_or(1), write.count.unwrap_or(1));
                *writes.entry(key).or_default() += 1;
            }
            Some(LoadControl::LdCtrlDeclarePropDesc(declaration)) => {
                if let Some(location) = selector_location(
                    declaration.obj_idx,
                    declaration.obj_type,
                    declaration.occurrence,
                    declaration.prop_id,
                    0,
                ) {
                    declarations.push((location, &declaration.prop_type));
                }
            }
            _ => {}
        }
    }

    let mut largest_end: BTreeMap<ResourceLocation, u32> = BTreeMap::new();

    for ((location, start, count), occurrences) in writes {
        if occurrences == 1 {
            let end = u32::from(start) + u32::from(count) - 1;
            let largest = largest_end.entry(location).or_default();
            *largest = (*largest).max(end);
        }
    }

    for (location, end) in largest_end {
        let mut width = u32::from(context.profile().property_element_size(&location));

        if width == 0 {
            width = declarations
                .iter()
                .find(|(declared, _)| *declared == location)
                .and_then(|(_, name)| PropertyDataType::from_name(name))
                .map_or(0, |data_type| u32::from(data_type.element_size(true)));
        }

        if width != 0 && end != 0 {
            written.push((location, width * end));
        }
    }

    for (location, size) in stamps {
        context.image.merge(Segment::canvas(context.image_location(location), size));
    }

    // A property the procedure writes starts from what the device holds
    // there from the factory.
    for (location, size) in written {
        let canvas = context.property_canvas(context.image_location(location), size);
        context.image.merge(canvas);
    }
}

pub(super) fn apply_fixups(context: &mut Context<'_>) -> Result<(), BuildError> {
    if !context.full() || context.ip_configuration_only() {
        return Ok(());
    }

    for application in context.applications() {
        for fixup in &application.fixups {
            let found = context.image.find(&fixup.location);

            let Some(index) = found.filter(|index| {
                context.image.get(*index).expect("found segments exist").location().space()
                    == AddressSpace::StandardMemory
            }) else {
                // TODO: report a fixup outside every segment as a warning.
                continue;
            };

            let address = context.profile().mask_entry(&fixup.entry_point).ok_or_else(|| {
                BuildError::ProductData(format!("mask has no entry point {} for a fixup", fixup.entry_point))
            })?;

            // Fixups write data only; validity stays as the product set it.
            let segment = context.image.get_mut(index).expect("found segments exist");
            let offset = (fixup.location.start() - segment.location().start()) as usize;

            for (position, byte) in address.to_be_bytes().into_iter().enumerate() {
                if let Some(target) = segment.data_mut().get_mut(offset + position) {
                    *target = byte;
                }
            }
        }
    }

    Ok(())
}
