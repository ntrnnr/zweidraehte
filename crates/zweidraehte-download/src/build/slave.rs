//! Task 14: the line-coupler slave processor's memory.

use super::{BuildError, Builder};
use crate::location::{AddressSpace, ImageRange, ResourceLocation};

impl Builder<'_> {
    /// Old line couplers run a second processor whose memory mirrors the main
    /// one's. When both images contain address 0100, the slave segment takes a
    /// copy of the whole standard-memory segment there, mask included, at its
    /// own location.
    pub(super) fn copy_lc_slave_memory_data(&mut self) -> Result<(), BuildError> {
        let canvases = self.profile().memory_segments();
        if !canvases.iter().any(|segment| segment.location().space() == AddressSpace::LcSlaveMemory) {
            return Ok(());
        }

        let at = |space| ImageRange::new(ResourceLocation::memory(space, 0x100), 1);

        let (Some(standard), Some(slave)) = (
            self.image.find_covering(&at(AddressSpace::StandardMemory)),
            self.image.find_covering(&at(AddressSpace::LcSlaveMemory)),
        ) else {
            return Ok(());
        };

        let source = self.image.get(standard).expect("found segments exist").clone();
        let target = self.image.get_mut(slave).expect("found segments exist");
        let location = *target.location();
        *target = crate::image::Segment::new(location, source.data().to_vec(), source.mask().map(<[u8]>::to_vec))?;

        Ok(())
    }
}
