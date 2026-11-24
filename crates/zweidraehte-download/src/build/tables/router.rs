//! The group filter table of routers and couplers.
//!
//! The table is a bitmap with one bit per group address: bit `a mod 8` of
//! byte `a / 8` passes address `a`. Only a coupler on a line address
//! (`x.y.0`) and a segment coupler filter. When the procedure clears the table before writing
//! it, runs of at least eight zero bytes are left out: the clear already
//! wrote them.

use zweidraehte_ets_files::schema::LoadControl;

use crate::build::{BuildError, Context};
use crate::image::Segment;
use crate::location::ImageRange;
use crate::profile::ResourceName;

const BITMAP_LENGTH: usize = 8192;
/// The shortest run of zero bytes a preceding clear makes unnecessary.
const CLEARED_RUN: usize = 8;

/// Format the filter table and tell whether the device has one to format.
pub(super) fn format(context: &mut Context<'_>) -> Result<bool, BuildError> {
    let address = u16::from_be_bytes(context.device().individual_address.0);
    if address & 0xFF != 0 && context.device().topology.segment_coupler.is_none() {
        return Ok(false);
    }

    // A mask may name a place where the device is told whether to filter by
    // its table at all. Where the product has a parameter at that very
    // place and its value is zero, the device does not look at the table,
    // and none is built for it. A product without such a parameter leaves
    // the device filtering.
    let switch = context.resource(ResourceName::GroupFilterTableUse).and_then(|resource| resource.location);

    let parameter =
        switch.and_then(|switch| context.first().parameters.iter().find(|parameter| parameter.location == switch));
    if parameter
        .and_then(|parameter| parameter.value.as_deref())
        .is_some_and(|value| value.iter().all(|byte| *byte == 0))
    {
        return Ok(false);
    }

    let Some(resource) = context.resource(ResourceName::GroupFilterTable) else { return Ok(false) };
    let Some(location) = resource.image_or_access_location() else { return Ok(false) };

    let location = context.image_location(location);

    let mut bitmap = vec![0u8; BITMAP_LENGTH];

    if let Some(filter) = &context.device().topology.group_filter {
        for group in &filter.addresses {
            let group = usize::from(u16::from_be_bytes(group.0));

            if group != 0 {
                bitmap[group / 8] |= 1 << (group % 8);
            }
        }
    }

    let length = (resource.length as usize).min(BITMAP_LENGTH);
    bitmap.truncate(length);

    let mut mask = vec![0xFF; length];
    let cleared = context.procedure.as_ref().is_some_and(|procedure| {
        procedure
            .controls()
            .iter()
            .any(|control| matches!(control.as_record(), Some(LoadControl::LdCtrlClearLCFilterTable(_))))
    });

    if cleared {
        let mut start = 0;

        while start < length {
            if bitmap[start] != 0 {
                start += 1;

                continue;
            }

            let end = (start..length).find(|index| bitmap[*index] != 0).unwrap_or(length);

            if end - start >= CLEARED_RUN {
                mask[start..end].fill(0);
            }

            start = end;
        }
    }

    if context.image.find_covering(&ImageRange::new(location, length as u32)).is_none() {
        context.image.merge(Segment::canvas(location, length as u32));
    }

    let index = context.image.find_covering(&ImageRange::new(location, length as u32)).expect("the canvas covers it");
    let segment = context.image.get_mut(index).expect("found segments exist");

    for (offset, (byte, mask)) in bitmap.iter().zip(&mask).enumerate() {
        segment.set_byte_masked(location.start() + offset as u32, *byte, *mask)?;
    }

    Ok(true)
}
