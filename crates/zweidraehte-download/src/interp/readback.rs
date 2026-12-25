//! Read device configuration for comparison without executing the load procedure.
//!
//! Inspect the procedure's write controls and read the corresponding device ranges.
//! This does not write to the device or advance its load state machines. The
//! resulting image marks the bytes actually read as valid for comparison with the
//! build.
//!
//! Read ordering and transfer boundaries are observable on the bus. Use this
//! sequence for compatibility with existing devices.
//!
//! 1. The pointers to the group address, group object and association
//!    tables, where the mask keeps them as resources; then how a coupler
//!    routes group telegrams.
//! 2. One unit for every control that writes: an absolute segment that is
//!    filled as it is allocated, a memory write, a relative memory write,
//!    and a property write that is verified and starts at the first
//!    element. A table's unit is as long as the table the device holds,
//!    which is asked first; any other unit is as long as the write.
//! 3. A coupler's filter table, where the coupler uses it.
//! 4. The units, in this order.
//!
//! A unit of the image is read only where the image has valid octets, in
//! runs: two runs with fewer than ten undefined octets between them are
//! one read, since asking twice costs more than the octets in between.
//!
//! A range the device refuses to give is left out of what comes back, and
//! so out of the comparison. Any other failure ends the reading.

use super::memory::{image_space, memory_space, relative_location};
use super::property::{image_location, selector};
use super::{ExecutionErrorKind, Failure, Outcome, Target, access_error};
use crate::access::{AccessErrorKind, AccessResult, DeviceManagement, MemorySpace, ObjectSelector};
use crate::build::decode::filter_table_in_use;
use crate::procedure::Procedure;
use crate::profile::{DeviceAccess, ResourceFlavour, ResourceName};
use crate::{AddressSpace, Image, ImageRange, ResourceLocation, Segment};
use zweidraehte_ets_files::schema::LoadControl;

/// Undefined octets between two runs of a unit from which on the runs are
/// read apart.
const GAP: usize = 10;

/// The load state machine, and the object type, of the group address
/// table and of the association table.
const ADDRESS_TABLE: u16 = 1;
const ASSOCIATION_TABLE: u16 = 2;

/// The table property of a table object, whose length is what the device
/// holds and not what a write of it names; so is the length of the group
/// object table's extended flags.
const TABLE: u16 = 23;
const GROUP_OBJECT_TABLE: u16 = 9;
const EXTENDED_FLAGS: u16 = 51;

// ================================================================================
// Units
// ================================================================================

/// One range a control writes, to be read back.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unit {
    location: ResourceLocation,
    size: u32,
    /// Which of its octets the image holds, where the image decides what
    /// is read: every segment of the image that overlaps the unit marks
    /// its valid octets. `None` reads the whole range.
    held: Option<Vec<u8>>,
}

impl Unit {
    /// Read the entire range regardless of image coverage.
    fn whole(location: ResourceLocation, size: u32) -> Self {
        Self { location, size, held: None }
    }

    /// A range read where `image` holds it. A range no segment of the
    /// image overlaps is read whole: nothing says which of it matters.
    fn held_in(location: ResourceLocation, size: u32, image: &Image) -> Self {
        let range = ImageRange::new(location, size);
        let mut held: Option<Vec<u8>> = None;

        for segment in image.iter().filter(|segment| range.overlaps(&segment.range())) {
            let held = held.get_or_insert_with(|| vec![0; size as usize]);

            for (index, octet) in held.iter_mut().enumerate() {
                let address = location.start() + index as u32;

                let Some(at) = address.checked_sub(segment.location().start()) else { continue };

                if at >= segment.size() {
                    break;
                }

                // A segment without a mask is valid throughout.
                *octet |= segment.mask().map_or(0xFF, |mask| mask[at as usize]);
            }
        }

        Self { location, size, held }
    }

    /// The parts of the unit to read, as offset and length. A unit of
    /// no octets, as a table property without an element is, has none: a
    /// read of nothing would still ask the device for an element.
    fn runs(&self) -> Vec<(u32, u32)> {
        match &self.held {
            None if self.size == 0 => Vec::new(),
            None => vec![(0, self.size)],
            Some(held) => runs(held),
        }
    }
}

/// The runs of valid octets in `held`, as offset and length, with every
/// gap shorter than [`GAP`] read along. A gap at either end is never read.
fn runs(held: &[u8]) -> Vec<(u32, u32)> {
    let length = held.len();

    // The first octet from `from` on that is valid, or is not.
    let next = |from: usize, valid: bool| (from..length).find(|index| (held[*index] != 0) == valid).unwrap_or(length);

    let mut runs = Vec::new();
    let mut start = next(0, true);

    while start < length {
        let mut end = next(start + 1, false);

        // The run goes on over a gap that is short and has valid octets
        // behind it.
        let resumed = loop {
            if end >= length {
                break length;
            }

            let resumed = next(end + 1, true);
            if resumed >= length || resumed - end >= GAP {
                break resumed;
            }

            end = next(resumed, false);
        };

        runs.push((start as u32, (end - start) as u32));
        start = resumed;
    }

    runs
}

// ================================================================================
// The plan
// ================================================================================

impl<D: DeviceManagement> Target<'_, D> {
    /// Read back what `procedure` writes of `image`.
    ///
    /// `association_entry_size` is the width of the device's association
    /// entries where its mask leaves that open (four octets, or two).
    ///
    /// The image returned has a segment wherever `image` has one, and
    /// more where the device's tables are longer than the built ones; an
    /// octet is valid in it exactly when it was read.
    pub(crate) async fn read_back(
        &mut self,
        procedure: &Procedure,
        image: &Image,
        association_entry_size: Option<u8>,
    ) -> AccessResult<Image> {
        self.read_back_units(procedure, image, association_entry_size).await.map_err(access_error)
    }

    /// Read the octets of `range` that `image` holds as valid. An octet of the
    /// segment returned is valid exactly when it was read.
    pub(crate) async fn read_held(&mut self, range: ImageRange, image: &Image) -> AccessResult<Segment> {
        let unit = Unit::held_in(range.location, range.size, image);

        self.read_unit(&unit).await.map_err(access_error)
    }

    async fn read_back_units(
        &mut self,
        procedure: &Procedure,
        image: &Image,
        association_entry_size: Option<u8>,
    ) -> Outcome<Image> {
        // What is read is laid over the image's own layout, so that a
        // range read in parts comes back as the one segment it is built as.
        let mut read = Image::new();

        for segment in image.iter() {
            read.merge(Segment::canvas(*segment.location(), segment.size()));
        }

        // ----------------------------------------------------------------
        // The table pointers
        // ----------------------------------------------------------------

        // Where the device keeps its association table decides where that
        // table is read: a device may have moved it from where the
        // procedure allocates it.
        let style = self.session.management_style;
        let mut association_table = None;

        for name in [
            ResourceName::GroupAddressTablePtr,
            ResourceName::GroupObjectTablePtr,
            ResourceName::GroupAssociationTablePtr,
        ] {
            let Some(resource) = self.profile.resource(name, DeviceAccess::Remote, style) else { continue };
            let Some(location) = resource.location else { continue };

            let pointer = self.read_located(&location, resource.length).await?;

            if name == ResourceName::GroupAssociationTablePtr {
                association_table = match (resource.flavour, &pointer[..]) {
                    // One octet, an offset into the page at 0100h.
                    (Some(ResourceFlavour::PtrStandardMemory100), [low, ..]) => Some(0x100 + u32::from(*low)),
                    (Some(ResourceFlavour::PtrStandardMemory100), _) => None,
                    (_, [high, low]) => Some(u32::from(u16::from_be_bytes([*high, *low]))),
                    _ => None,
                }
                .filter(|address| *address != 0);
            }

            read.merge(Segment::unmasked(location, pointer));
        }

        // ----------------------------------------------------------------
        // A coupler's routing of group telegrams
        // ----------------------------------------------------------------

        // Whether a coupler uses its filter table is a setting of the
        // device, one octet for both of its lines or one for each. It is
        // read before anything else of the configuration, since the
        // table itself is read only where it is in use.
        if self.profile.has_filter_table() {
            let located = |target: &Self, name: ResourceName| {
                let resource = target.profile.resource(name, DeviceAccess::Remote, style)?;
                let location = resource.location.filter(|location| location.space() != AddressSpace::None)?;

                Some((location, resource.length))
            };

            let settings = match located(self, ResourceName::LcGrpConfig) {
                Some(both) => vec![both],
                None => {
                    match (located(self, ResourceName::MainLcGrpConfig), located(self, ResourceName::SubLcGrpConfig)) {
                        (Some(main), Some(sub)) => vec![main, sub],
                        _ => Vec::new(),
                    }
                }
            };

            for (location, length) in settings {
                let setting = self.read_located(&location, length).await?;
                read.merge(Segment::unmasked(location, setting));
            }
        }

        // ----------------------------------------------------------------
        // One unit for every control that writes
        // ----------------------------------------------------------------

        let secure = self.session.is_secure();
        let mut segment_write = true;

        let mut units = Vec::new();
        for control in procedure.controls() {
            // What is written only to a secured device is not there to be
            // read on a plain connection.
            if control.secure_only() && !secure {
                continue;
            }

            let Some(record) = control.as_record() else { continue };

            match record {
                LoadControl::LdCtrlSetControlVariable(variable) if variable.name == "EnableSegmentWrite" => {
                    segment_write = variable.value;
                }

                // A segment at a fixed address that the load fills as it
                // allocates it (`interp::lsm::run`).
                LoadControl::LdCtrlAbsSegment(segment) if segment_write && segment.mem_type & 3 == 3 => {
                    let address = u32::from(segment.address);
                    let table = |number: u16| {
                        segment.lsm_idx.map(u16::from) == Some(number) || segment.obj_type == Some(number)
                    };

                    if table(ADDRESS_TABLE) {
                        // One length octet, then two octets an entry. An
                        // empty table still has the device's own address.
                        let entries = self.table_length(ResourceLocation::standard_memory(address), 1).await?;
                        units.push(Unit::whole(ResourceLocation::standard_memory(address), 1 + entries.max(1) * 2));
                    } else if table(ASSOCIATION_TABLE) {
                        let address = association_table.unwrap_or(address);
                        let entries = self.table_length(ResourceLocation::standard_memory(address), 1).await?;
                        units.push(Unit::whole(ResourceLocation::standard_memory(address), 1 + entries * 2));
                    } else {
                        let location = ResourceLocation::standard_memory(address);
                        units.push(Unit::held_in(location, u32::from(segment.size), image));
                    }
                }

                // A property write that is verified is one a device has to
                // give back. A write from a later element on extends what
                // an earlier one began, and is read with that one.
                LoadControl::LdCtrlWriteProp(write) if write.verify && write.start_element.unwrap_or(1) == 1 => {
                    let object = selector(write.obj_idx, write.obj_type, write.occurrence)?;
                    let location = image_location(object, write.prop_id, 0);
                    let counted = write.prop_id == TABLE
                        || (write.obj_type == Some(GROUP_OBJECT_TABLE) && write.prop_id == EXTENDED_FLAGS);

                    // The object is looked up once for every write, also
                    // where the type of its property is known without the
                    // device: the write is of that object, wherever the
                    // device has it. What is asked of the device then is
                    // asked by the index found.
                    let found = ObjectSelector::Index(self.indexed(object).await?);

                    let count = if counted {
                        let current = self.read_elements(found, write.prop_id, 0, 1, 2).await?;
                        u32::from(word(&current)?)
                    } else {
                        u32::from(write.count.unwrap_or(1))
                    };

                    let pdt = match self.known_pdt(object, write.prop_id) {
                        Some(pdt) => pdt,
                        None => self.pdt(found, write.prop_id).await?,
                    };

                    let width = u32::from(pdt.element_size(false));
                    units.push(Unit::whole(location, width * count));
                }

                // A coupler's filter and slave memory are not read back by
                // their writes.
                LoadControl::LdCtrlWriteMem(write) => {
                    let space = memory_space(write.address_space.as_deref())?;
                    if matches!(space, MemorySpace::LcFilter | MemorySpace::LcSlave) {
                        continue;
                    }

                    let location = ResourceLocation::memory(image_space(space), write.address);
                    let range = ImageRange::new(location, write.size);

                    // A write of inline data alone leaves nothing in the
                    // image to compare with.
                    if image.iter().any(|segment| segment.range().overlaps(&range)) {
                        units.push(Unit::held_in(location, write.size, image));
                    }
                }

                LoadControl::LdCtrlWriteRelMem(write) => {
                    let object = selector(write.obj_idx, write.obj_type, write.occurrence)?;
                    let location = relative_location(object, write.offset);

                    // A table object is named by its type where the
                    // control gives one, else by its index.
                    let table = |number: u16| match write.obj_type {
                        Some(object_type) => object_type == number,
                        None => write.obj_idx.map(u16::from) == Some(number),
                    };

                    if table(ADDRESS_TABLE) {
                        let entries = self.table_length(location, 2).await?;
                        units.push(Unit::whole(location, 2 + entries * 2));
                    } else if table(ASSOCIATION_TABLE) {
                        let entries = self.table_length(location, 2).await?;

                        let width = if association_entry_size == Some(4) { 4 } else { 2 };

                        units.push(Unit::whole(location, 2 + entries * width));
                    } else {
                        units.push(Unit::held_in(location, write.size, image));
                    }
                }

                // Everything else writes nothing a comparison reads: load
                // state machines, relative segments (the device fills
                // them), images loaded into properties, comparisons,
                // restarts.
                _ => {}
            }
        }

        // A coupler's filter table is read last and whole, whatever of it
        // the image holds as valid (a build leaves out what a clearing of
        // the table makes zero anyway). It is read only where the built
        // configuration and the device's own both filter by it: a table
        // one side does not look at says nothing about that side.
        if let Some(resource) = self.profile.resource(ResourceName::GroupFilterTable, DeviceAccess::Remote, style)
            && let Some(location) = resource
                .location
                .filter(|location| !matches!(location.space(), AddressSpace::None | AddressSpace::Pointer))
            && filter_table_in_use(image, &self.profile, style)
            && filter_table_in_use(&read, &self.profile, style)
        {
            units.push(Unit::whole(location, resource.length));
        }

        // ----------------------------------------------------------------
        // The reads
        // ----------------------------------------------------------------

        for unit in &units {
            read.merge(self.read_unit(unit).await?);
        }

        Ok(read)
    }

    /// The number of entries the table at `location` says it has, in a
    /// length field of `width` octets.
    async fn table_length(&mut self, location: ResourceLocation, width: u32) -> Outcome<u32> {
        let length = self.read_located(&location, width).await?;

        match length[..] {
            [entries] => Ok(u32::from(entries)),
            _ => Ok(u32::from(word(&length)?)),
        }
    }

    /// Read the runs in `unit` into a segment covering its full range. Mark only
    /// bytes returned by the device as valid.
    async fn read_unit(&mut self, unit: &Unit) -> Outcome<Segment> {
        let mut segment = Segment::canvas(unit.location, unit.size);

        for (offset, size) in unit.runs() {
            let location = unit.location.offset(i64::from(offset));

            let data = match self.read_located(&location, size).await {
                Ok(data) => data,
                // TODO: a device's refusal has no kind of its own; what a
                // device does not have is taken for what it does not give.
                Err(failure)
                    if matches!(
                        failure.kind,
                        ExecutionErrorKind::Access(AccessErrorKind::ResourceUnavailable | AccessErrorKind::ValueVoid)
                    ) =>
                {
                    continue;
                }
                Err(failure) => return Err(failure),
            };

            segment.set_bytes(location.start(), &data).map_err(|error| Failure::invalid(error.to_string()))?;
            segment
                .validate(location.start(), data.len() as u32)
                .map_err(|error| Failure::invalid(error.to_string()))?;
        }

        Ok(segment)
    }
}

/// A big-endian word a device answered a length with.
fn word(octets: &[u8]) -> Outcome<u16> {
    match *octets {
        [high, low] => Ok(u16::from_be_bytes([high, low])),
        _ => Err(Failure::invalid(format!("a length of {} octets", octets.len()))),
    }
}

// ================================================================================
// Laying the two images side by side
// ================================================================================

/// One octet a device holds differently from its configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OctetDifference {
    pub location: ResourceLocation,
    pub configured: u8,
    pub device: u8,
}

/// The octets of `read` that differ from `image`: those that were read,
/// that `image` holds as valid, and that lie in none of the `excluded`
/// ranges.
///
/// Validity gates an octet as a whole. An octet the image holds in part
/// is compared in full, since what a device keeps in the other bits of it
/// is the fill the build put there.
///
/// `first_app_object` is the index of the device's first application
/// object: a property may be held under its object's index in the device
/// or under its index among the application's objects.
pub(crate) fn differing_octets(
    image: &Image,
    read: &Image,
    excluded: &[ImageRange],
    first_app_object: u16,
) -> Vec<OctetDifference> {
    let mut differing = Vec::new();
    for segment in read.iter() {
        for (index, device) in segment.data().iter().enumerate() {
            if segment.mask().is_some_and(|mask| mask[index] == 0) {
                continue;
            }

            let location = segment.location().offset(index as i64);

            let octet = ImageRange::new(location, 1);
            if excluded.iter().any(|range| range.overlaps(&octet)) {
                continue;
            }

            let views =
                [location, location.to_app_property(first_app_object), location.to_system_property(first_app_object)];

            let Some((held, view)) = views.iter().find_map(|view| Some((image.covering(*view, 1)?, *view))) else {
                continue;
            };

            let at = (view.start() - held.location().start()) as usize;
            if held.mask().is_some_and(|mask| mask[at] == 0) {
                continue;
            }

            // The octet is named as the configuration names it: a
            // property by the object's place among the application's
            // objects where the image holds it so.
            let configured = held.data()[at];

            if configured != *device {
                differing.push(OctetDifference { location: view, configured, device: *device });
            }
        }
    }

    differing
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_octets_are_read_in_runs_that_take_short_gaps_along() {
        let held = |pattern: &[(usize, u8)]| -> Vec<u8> {
            pattern.iter().flat_map(|(count, octet)| core::iter::repeat_n(*octet, *count)).collect()
        };

        // Nothing valid, nothing read; all valid, one read.
        assert!(runs(&held(&[(12, 0)])).is_empty());
        assert_eq!(runs(&held(&[(12, 0xFF)])), [(0, 12)]);
        assert!(runs(&[]).is_empty());

        // Undefined octets at either end are never read.
        assert_eq!(runs(&held(&[(3, 0), (4, 0xFF), (5, 0)])), [(3, 4)]);

        // Nine undefined octets between two runs are read along; ten
        // part the runs.
        assert_eq!(runs(&held(&[(2, 0xFF), (9, 0), (2, 0x01)])), [(0, 13)]);
        assert_eq!(runs(&held(&[(2, 0xFF), (10, 0), (2, 0x01)])), [(0, 2), (12, 2)]);

        // Each gap is measured by itself: several short ones make one read.
        assert_eq!(runs(&held(&[(1, 1), (9, 0), (1, 1), (9, 0), (1, 1), (10, 0), (1, 1)])), [(0, 21), (31, 1)]);
    }

    #[test]
    fn a_unit_of_no_octets_is_not_read() {
        let location = ResourceLocation::property(17, 0, 53, 0);

        assert!(Unit::whole(location, 0).runs().is_empty());
        assert_eq!(Unit::whole(location, 18).runs(), [(0, 18)]);
    }

    #[test]
    fn a_unit_is_read_where_the_image_holds_it() {
        let mut image = Image::new();
        let mut partly = Segment::canvas(ResourceLocation::standard_memory(0x4000), 16);
        partly.validate(0x4004, 2).expect("in the segment");
        image.merge(partly);
        image.merge(Segment::unmasked(ResourceLocation::standard_memory(0x4100), vec![0; 4]));

        // The unit takes the validity of the segment it lies in.
        let unit = Unit::held_in(ResourceLocation::standard_memory(0x4002), 8, &image);
        assert_eq!(unit.held.as_deref(), Some(&[0, 0, 0xFF, 0xFF, 0, 0, 0, 0][..]));
        assert_eq!(unit.runs(), [(2, 2)]);

        // A segment without a mask is valid throughout, also where the
        // unit reaches beyond it.
        let unit = Unit::held_in(ResourceLocation::standard_memory(0x40FE), 8, &image);
        assert_eq!(unit.runs(), [(2, 4)]);

        // No segment of the image there: read whole.
        let unit = Unit::held_in(ResourceLocation::standard_memory(0x5000), 8, &image);
        assert_eq!(unit.held, None);
        assert_eq!(unit.runs(), [(0, 8)]);
    }

    #[test]
    fn only_octets_read_and_held_as_valid_are_compared() {
        let at = ResourceLocation::standard_memory;
        let mut image = Image::new();
        let mut built = Segment::unmasked(at(0x4000), vec![1, 2, 3, 4, 5, 6]);
        built.set_mask(Some(vec![0xFF, 0xFF, 0, 0xFF, 0x0F, 0xFF])).expect("as long as the data");
        image.merge(built);

        let mut read = Image::new();
        let mut answered = Segment::canvas(at(0x4000), 6);

        // The device differs at 4001h, 4002h, 4004h and 4005h; 4003h was
        // not read.
        answered.set_bytes(0x4000, &[1, 9, 9]).expect("in the segment");
        answered.validate(0x4000, 3).expect("in the segment");
        answered.set_bytes(0x4004, &[0xF5, 9]).expect("in the segment");
        answered.validate(0x4004, 2).expect("in the segment");
        read.merge(answered);

        // Read where the image holds nothing at all.
        read.merge(Segment::unmasked(at(0x5000), vec![7]));

        let found = differing_octets(&image, &read, &[ImageRange::new(at(0x4005), 1)], 0);

        assert_eq!(found, [
            OctetDifference { location: at(0x4001), configured: 2, device: 9 },
            // Held in part: compared in full.
            OctetDifference { location: at(0x4004), configured: 5, device: 0xF5 },
        ]);
    }
}
