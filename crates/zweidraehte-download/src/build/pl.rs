//! Task 13: power-line configuration.

use super::{BuildError, Context};
use crate::image::Segment;
use crate::location::ImageRange;
use crate::profile::{ResourceFlavour, ResourceName};

/// The medium type of KNX PL110.
const PL110: &str = "MT-1";

/// The power-line configuration byte the image gets: every bit set, bit 4
/// clear in a domain with a repeater, bits 2 and 4 clear on a repeater.
fn pl_repeater_configuration(topology: &crate::provider::TopologyConfiguration) -> u8 {
    let mut value = 0xFF;

    if topology.pl_repeater_in_domain {
        value &= 0xEF;
    }

    if topology.pl_repeater {
        value &= 0xEB;
    }

    value
}

/// The power-line configuration byte `current` as the address session
/// patches it. Unlike the image, the patch sets bits 2 and 4 again on any
/// device that is no repeater, so only a repeater keeps bit 4 clear for a
/// repeater in its domain; the other bits stay.
pub(crate) fn pl_repeater_patch(current: u8, topology: &crate::provider::TopologyConfiguration) -> u8 {
    let value = if topology.pl_repeater_in_domain { current & 0xEF } else { current | 0x10 };

    if topology.pl_repeater { value & 0xEB } else { value | 0x14 }
}

/// Write the power-line configuration byte of BCU1 PL devices.
///
/// The byte starts with every bit set; bit 4 clears for a domain with a
/// repeater, bits 2 and 4 for a device that is a repeater.
pub(super) fn apply_pl_config(context: &mut Context<'_>) -> Result<(), BuildError> {
    let profile = context.profile();
    if profile.medium_type() != Some(PL110) && profile.other_medium_type() != Some(PL110) {
        return Ok(());
    }

    let Some(resource) = context.resource(ResourceName::ReConfig) else { return Ok(()) };
    let Some(location) = resource.image_or_access_location() else { return Ok(()) };

    let location = context.image_location(location);
    let length = resource.length.max(1);

    if context.image.find_covering(&ImageRange::new(location, length)).is_none() {
        context.image.merge(Segment::canvas(location, length));
    }

    if resource.flavour == Some(ResourceFlavour::ReConfigBcu1Pl) {
        let value = pl_repeater_configuration(&context.input.device.topology);
        let index = context.image.find_covering(&ImageRange::new(location, 1)).expect("the canvas covers it");
        context.image.get_mut(index).expect("found segments exist").set_byte(location.start(), value)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::TopologyConfiguration;

    #[test]
    fn the_repeater_bits_follow_the_domain_and_the_device() {
        let plain = TopologyConfiguration::default();
        let in_domain = TopologyConfiguration { pl_repeater_in_domain: true, ..Default::default() };
        let repeater = TopologyConfiguration { pl_repeater_in_domain: true, pl_repeater: true, ..Default::default() };

        assert_eq!(pl_repeater_configuration(&plain), 0xFF);
        assert_eq!(pl_repeater_configuration(&in_domain), 0xEF);
        assert_eq!(pl_repeater_configuration(&repeater), 0xEB);
    }

    #[test]
    fn the_address_session_patch_keeps_bit_4_clear_only_on_a_repeater() {
        let plain = TopologyConfiguration::default();
        let in_domain = TopologyConfiguration { pl_repeater_in_domain: true, ..Default::default() };
        let repeater = TopologyConfiguration { pl_repeater_in_domain: true, pl_repeater: true, ..Default::default() };

        // The device's other bits stay.
        assert_eq!(pl_repeater_patch(0x40, &plain), 0x54);
        assert_eq!(pl_repeater_patch(0x00, &in_domain), 0x14);
        assert_eq!(pl_repeater_patch(0xFF, &repeater), 0xEB);
    }
}
