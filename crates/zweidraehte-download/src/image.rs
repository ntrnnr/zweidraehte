//! The device image: sorted, non-overlapping segments of bytes and masks.
//!
//! A segment's optional mask qualifies each data byte: `FF` means fully
//! defined and written, `00` means the byte contributes nothing to a write
//! (its data may still be nonzero background), anything else means only the
//! set bits are defined and a write needs read-modify-write. A segment without
//! a mask is fully defined. "No mask" and "all FF" are distinct states: merging
//! treats them differently, so the difference survives into the result.
//!
//! [`Image::merge`] is the fundamental operation and its overlap rules decide
//! which contribution wins. They are not a general last-writer-wins: two
//! unmasked segments resolve in favour of the later start (or, with equal
//! starts, of the segment already present), a masked segment never overwrites
//! an unmasked one, and two masked contributions OR their defined bits.

use crate::error::ImageError;
use crate::location::{AddressSpace, ImageRange, ResourceLocation};

/// One contiguous run of image bytes in a single address space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    location: ResourceLocation,
    data: Vec<u8>,
    mask: Option<Vec<u8>>,
}

impl Segment {
    pub fn new(location: ResourceLocation, data: Vec<u8>, mask: Option<Vec<u8>>) -> Result<Self, ImageError> {
        if let Some(mask) = &mask
            && mask.len() != data.len()
        {
            return Err(ImageError::LengthMismatch { data: data.len(), mask: mask.len() });
        }

        Ok(Self { location, data, mask })
    }

    /// A fully defined segment.
    pub fn unmasked(location: ResourceLocation, data: Vec<u8>) -> Self {
        Self { location, data, mask: None }
    }

    /// A zero-filled segment whose bytes are all undefined.
    pub fn canvas(location: ResourceLocation, size: u32) -> Self {
        let size = size as usize;
        Self { location, data: vec![0; size], mask: Some(vec![0; size]) }
    }

    pub fn location(&self) -> &ResourceLocation {
        &self.location
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn mask(&self) -> Option<&[u8]> {
        self.mask.as_deref()
    }

    /// Data bytes for patches that leave validity unchanged.
    pub fn data_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }

    pub fn mask_mut(&mut self) -> Option<&mut [u8]> {
        self.mask.as_deref_mut()
    }

    /// Replace the mask, or remove it with `None`.
    pub fn set_mask(&mut self, mask: Option<Vec<u8>>) -> Result<(), ImageError> {
        if let Some(mask) = &mask
            && mask.len() != self.data.len()
        {
            return Err(ImageError::LengthMismatch { data: self.data.len(), mask: mask.len() });
        }

        self.mask = mask;

        Ok(())
    }

    pub fn size(&self) -> u32 {
        self.data.len() as u32
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn range(&self) -> ImageRange {
        ImageRange::new(self.location, self.size())
    }

    /// Grow to `size` bytes with zero data, and zero mask bytes if masked.
    /// A shorter `size` leaves the segment unchanged.
    pub fn extend(&mut self, size: u32) {
        let size = size as usize;
        if size <= self.data.len() {
            return;
        }

        self.data.resize(size, 0);

        if let Some(mask) = &mut self.mask {
            mask.resize(size, 0);
        }
    }

    // --------------------------------------------------------------------
    // Byte operations at absolute addresses
    // --------------------------------------------------------------------

    // These address bytes by their absolute start (memory address or
    // property byte offset), as the build tasks do. They all change the mask,
    // so an unmasked segment refuses them.

    /// Store `value` with validity `mask`.
    pub fn set_byte_masked(&mut self, address: u32, value: u8, mask: u8) -> Result<(), ImageError> {
        let (data, masks) = self.window(address, 1)?;
        data[0] = value;
        masks[0] = mask;

        Ok(())
    }

    /// Store a fully defined byte.
    pub fn set_byte(&mut self, address: u32, value: u8) -> Result<(), ImageError> {
        self.set_byte_masked(address, value, 0xFF)
    }

    /// Replace the bits selected by `mask` and mark them defined:
    /// `data = (old & !mask) | (value & mask)`, `validity |= mask`.
    pub fn merge_byte(&mut self, address: u32, value: u8, mask: u8) -> Result<(), ImageError> {
        let (data, masks) = self.window(address, 1)?;
        data[0] = (data[0] & !mask) | (value & mask);
        masks[0] |= mask;

        Ok(())
    }

    /// Store a fully defined big-endian word.
    pub fn set_word(&mut self, address: u32, value: u16) -> Result<(), ImageError> {
        self.set_bytes(address, &value.to_be_bytes())
    }

    /// Store fully defined bytes.
    pub fn set_bytes(&mut self, address: u32, values: &[u8]) -> Result<(), ImageError> {
        let (data, masks) = self.window(address, values.len())?;
        data.copy_from_slice(values);
        masks.fill(0xFF);

        Ok(())
    }

    /// Mark bytes fully defined, keeping their data.
    pub fn validate(&mut self, address: u32, length: u32) -> Result<(), ImageError> {
        let (_, masks) = self.window(address, length as usize)?;
        masks.fill(0xFF);

        Ok(())
    }

    /// Mark bytes undefined, keeping their data as background.
    pub fn invalidate(&mut self, address: u32, length: u32) -> Result<(), ImageError> {
        let (_, masks) = self.window(address, length as usize)?;
        masks.fill(0x00);

        Ok(())
    }

    /// Mutable data and mask bytes for `length` bytes at `address`.
    fn window(&mut self, address: u32, length: usize) -> Result<(&mut [u8], &mut [u8]), ImageError> {
        let location = self.location;
        let offset = address.wrapping_sub(location.start()) as usize;

        let out_of_range = ImageError::OutOfRange { location, address, length };

        let end = offset.checked_add(length).ok_or(out_of_range.clone())?;
        if end > self.data.len() {
            return Err(out_of_range);
        }

        let mask = self.mask.as_mut().ok_or(ImageError::Unmasked { location })?;

        Ok((&mut self.data[offset..end], &mut mask[offset..end]))
    }
}

/// The complete set of segments to place on a device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Image {
    segments: Vec<Segment>,
}

impl Image {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    pub fn iter(&self) -> impl Iterator<Item = &Segment> {
        self.segments.iter()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Segment> {
        self.segments.iter_mut()
    }

    pub fn get(&self, index: usize) -> Option<&Segment> {
        self.segments.get(index)
    }

    pub fn get_mut(&mut self, index: usize) -> Option<&mut Segment> {
        self.segments.get_mut(index)
    }

    pub fn len(&self) -> usize {
        self.segments.len()
    }

    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    pub fn remove(&mut self, index: usize) -> Segment {
        self.segments.remove(index)
    }

    pub fn into_segments(self) -> Vec<Segment> {
        self.segments
    }

    // ====================================================================
    // Merging
    // ====================================================================

    /// Insert `segment`, coalescing it with every segment it overlaps.
    ///
    /// The segment goes to its sorted position, before an existing segment
    /// with an equal start. Coalescing begins at the segment preceding that
    /// position and joins each segment with its successor while they overlap.
    /// It may step over one non-overlapping pair at the start (the predecessor
    /// that does not touch the new segment); after that, the first
    /// non-overlapping pair ends it. An empty segment is ignored.
    pub fn merge(&mut self, segment: Segment) {
        if segment.is_empty() {
            return;
        }

        let index = self.position(segment.location());
        self.segments.insert(index, segment);
        self.coalesce(index.saturating_sub(1));
    }

    /// Insert `segment`, which must not overlap any existing segment.
    pub fn add(&mut self, segment: Segment) -> Result<(), ImageError> {
        let range = segment.range();
        if self.segments.iter().any(|existing| existing.range().overlaps(&range)) {
            return Err(ImageError::Overlap { location: *segment.location() });
        }

        self.merge(segment);

        Ok(())
    }

    /// Locate the matching segment start or the insertion point before the next
    /// segment.
    fn position(&self, location: &ResourceLocation) -> usize {
        match self.segments.binary_search_by(|existing| existing.location().cmp(location)) {
            Ok(index) | Err(index) => index,
        }
    }

    fn coalesce(&mut self, mut index: usize) {
        let mut first_pair = true;

        while index + 1 < self.segments.len() {
            if !self.segments[index].range().overlaps(&self.segments[index + 1].range()) {
                if !first_pair {
                    break;
                }

                index += 1;
                first_pair = false;

                continue;
            }

            let later = self.segments.remove(index + 1);
            join_overlapping(&mut self.segments[index], &later);
            first_pair = false;
        }
    }

    /// Join exactly adjacent segments of the same address space.
    ///
    /// Only the number of segments changes, which in turn changes how many
    /// transfers a "write this range" control produces. A missing mask joins
    /// as all `FF`.
    pub fn combine_adjacent(&mut self) {
        let mut index = 0;

        while index + 1 < self.segments.len() {
            let (earlier, later) = (&self.segments[index], &self.segments[index + 1]);

            let adjacent = earlier.location().same_address_space(later.location())
                && earlier.location().start().wrapping_add(earlier.size()) == later.location().start();
            if !adjacent {
                index += 1;

                continue;
            }

            let later = self.segments.remove(index + 1);
            let earlier = &mut self.segments[index];
            let size = earlier.data.len();
            let end = size.max(span_end(earlier, &later));

            earlier.data.resize(end, 0);

            if earlier.mask.is_none() && later.mask.is_some() {
                earlier.mask = Some(vec![0xFF; size]);
            }

            if let Some(mask) = &mut earlier.mask {
                mask.resize(end, 0);
            }

            earlier.data[size..end].copy_from_slice(&later.data[..end - size]);

            match (&later.mask, &mut earlier.mask) {
                (Some(later_mask), Some(mask)) => mask[size..end].copy_from_slice(&later_mask[..end - size]),
                (None, Some(mask)) => mask[size..end].fill(0xFF),
                (_, None) => {}
            }
        }
    }

    // ====================================================================
    // Lookup
    // ====================================================================

    /// The index of the segment containing `location`: an equal start, or a
    /// segment beginning before it and covering it.
    pub fn find(&self, location: &ResourceLocation) -> Option<usize> {
        self.find_overlapping(&ImageRange::new(*location, 0))
    }

    /// As [`Image::find`], retrying the other view of an application
    /// interface object on a miss.
    ///
    /// Product data and load controls may address the same application object
    /// by index or relative to the first application object. Returns the
    /// segment index and the location in the view that matched.
    pub fn find_either_view(
        &self,
        location: &ResourceLocation,
        first_app_object: u16,
    ) -> Option<(usize, ResourceLocation)> {
        if let Some(index) = self.find(location) {
            return Some((index, *location));
        }

        // The indexed view converts without checking that the object is an
        // application object; an index below the first one wraps and simply
        // finds nothing.
        let other = match location.space() {
            AddressSpace::SystemProperty => ResourceLocation::app_property(
                location.object().wrapping_sub(first_app_object),
                location.property_id(),
                location.start(),
            ),
            AddressSpace::AppProperty => location.to_system_property(first_app_object),
            _ => return None,
        };

        self.find(&other).map(|index| (index, other))
    }

    /// The index of a segment sharing a byte with `range`, preferring an
    /// equal start, then the preceding segment, then the following one.
    pub fn find_overlapping(&self, range: &ImageRange) -> Option<usize> {
        match self.segments.binary_search_by(|existing| existing.location().cmp(&range.location)) {
            Ok(index) => Some(index),
            Err(index) => {
                if index > 0 && range.overlaps(&self.segments[index - 1].range()) {
                    return Some(index - 1);
                }

                (index < self.segments.len() && range.overlaps(&self.segments[index].range())).then_some(index)
            }
        }
    }

    /// The index of the segment containing all of `range`.
    pub fn find_covering(&self, range: &ImageRange) -> Option<usize> {
        let index = self.find_overlapping(range)?;
        let segment = &self.segments[index];
        let start = segment.location().start();
        let wanted = range.location.start();

        let covers = start <= wanted && start.wrapping_add(segment.size()) >= wanted.wrapping_add(range.size);
        covers.then_some(index)
    }

    /// The segment containing `length` bytes at `location`.
    pub fn covering(&self, location: ResourceLocation, length: u32) -> Option<&Segment> {
        let index = self.find_covering(&ImageRange::new(location, length))?;

        self.segments.get(index)
    }

    /// The segment containing `length` bytes at `location`, to write into.
    pub fn covering_mut(&mut self, location: ResourceLocation, length: u32) -> Option<&mut Segment> {
        let index = self.find_covering(&ImageRange::new(location, length))?;

        self.segments.get_mut(index)
    }

    /// The segment containing `length` bytes at `location`, laid down as a
    /// canvas where the image holds none. `None` where the canvas could
    /// not be merged into the image so that one segment holds the range.
    pub fn covering_or_canvas(&mut self, location: ResourceLocation, length: u32) -> Option<&mut Segment> {
        let range = ImageRange::new(location, length);

        if self.find_covering(&range).is_none() {
            self.merge(Segment::canvas(location, length));
        }

        let index = self.find_covering(&range)?;

        self.segments.get_mut(index)
    }

    /// The byte at `location`, or zero where the image holds none there.
    pub fn byte_at(&self, location: ResourceLocation) -> u8 {
        self.covering(location, 1)
            .and_then(|segment| segment.data().get(location.start().wrapping_sub(segment.location().start()) as usize))
            .copied()
            .unwrap_or(0)
    }

    /// The validity mask of the byte at `location`: zero where the image
    /// holds no byte there, or holds one it does not define.
    pub fn mask_at(&self, location: ResourceLocation) -> u8 {
        self.covering(location, 1)
            .and_then(|segment| {
                segment
                    .mask()
                    .and_then(|mask| mask.get(location.start().wrapping_sub(segment.location().start()) as usize))
            })
            .copied()
            .unwrap_or(0)
    }

    /// The index of the segment containing `location`, adding a zero canvas of
    /// `size` bytes when there is none and growing a shorter one.
    pub fn find_or_add(&mut self, location: &ResourceLocation, size: u32) -> Result<usize, ImageError> {
        if let Some(index) = self.find(location) {
            let segment = &mut self.segments[index];
            let start = segment.location().start();
            let wanted_end = location.start().wrapping_add(size);

            if start.wrapping_add(segment.size()) < wanted_end {
                segment.extend(wanted_end.wrapping_sub(start));
            }

            return Ok(index);
        }

        if size == 0 {
            return Err(ImageError::Empty { location: *location });
        }

        self.add(Segment::canvas(*location, size))?;

        Ok(self.find(location).expect("an added segment is found at its own start"))
    }
}

/// The length a coalesced segment needs to reach the end of `later`.
fn span_end(earlier: &Segment, later: &Segment) -> usize {
    later.location().start().wrapping_add(later.size()).wrapping_sub(earlier.location().start()) as usize
}

/// Join `later` into `earlier`, which starts no later and overlaps it.
fn join_overlapping(earlier: &mut Segment, later: &Segment) {
    let size = earlier.data.len();
    let end = size.max(span_end(earlier, later));
    let shift = later.location().start().wrapping_sub(earlier.location().start()) as usize;

    // Growing first gives an unmasked earlier segment a mask when the later
    // one has one: `FF` over its own bytes, zero over the new tail. From then
    // on both are masked, so the overlap below ORs their defined bits.
    if end > size {
        earlier.data.resize(end, 0);

        if earlier.mask.is_none() && later.mask.is_some() {
            earlier.mask = Some(vec![0xFF; size]);
        }

        if let Some(mask) = &mut earlier.mask {
            mask.resize(end, 0);
        }
    }

    // The shared bytes.
    if shift < size {
        let shared = (size - shift).min(later.data.len());
        let target = shift..shift + shared;

        match (&mut earlier.mask, &later.mask) {
            (None, None) => earlier.data[target].copy_from_slice(&later.data[..shared]),
            (Some(mask), None) => {
                earlier.data[target.clone()].copy_from_slice(&later.data[..shared]);
                mask[target].fill(0xFF);
            }
            // A masked contribution never overwrites unmasked bytes.
            (None, Some(_)) => {}
            (Some(mask), Some(later_mask)) => {
                for (offset, position) in target.enumerate() {
                    let (later_data, later_bits) = (later.data[offset], later_mask[offset]);
                    let (data, bits) = (earlier.data[position], mask[position]);

                    if bits != 0 || later_bits != 0 {
                        earlier.data[position] = (data & bits) | (later_data & later_bits);
                        mask[position] = bits | later_bits;
                    } else {
                        earlier.data[position] = data | later_data;
                        mask[position] = 0;
                    }
                }
            }
        }
    }

    // The tail beyond the earlier segment's old end.
    if end > size {
        let source = size - shift..end - shift;
        earlier.data[size..end].copy_from_slice(&later.data[source.clone()]);

        match (&mut earlier.mask, &later.mask) {
            (Some(mask), Some(later_mask)) => mask[size..end].copy_from_slice(&later_mask[source]),
            (Some(mask), None) => mask[size..end].fill(0xFF),
            (None, _) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory(start: u32) -> ResourceLocation {
        ResourceLocation::standard_memory(start)
    }

    fn unmasked(start: u32, data: &[u8]) -> Segment {
        Segment::unmasked(memory(start), data.to_vec())
    }

    fn masked(start: u32, data: &[u8], mask: &[u8]) -> Segment {
        Segment::new(memory(start), data.to_vec(), Some(mask.to_vec())).unwrap()
    }

    fn single(image: &Image) -> &Segment {
        assert_eq!(image.len(), 1, "{image:?}");
        &image.segments()[0]
    }

    // ------------------------------------------------------------------
    // Overlap rules
    // ------------------------------------------------------------------

    #[test]
    fn unmasked_overlap_prefers_the_later_start() {
        let mut image = Image::new();
        image.merge(unmasked(0x100, &[1, 1, 1, 1]));
        image.merge(unmasked(0x102, &[2, 2]));

        assert_eq!(single(&image).data(), [1, 1, 2, 2]);
        assert_eq!(single(&image).mask(), None);
    }

    #[test]
    fn unmasked_equal_start_keeps_the_segment_already_present() {
        let mut image = Image::new();
        image.merge(unmasked(0x100, &[1, 1]));
        image.merge(unmasked(0x100, &[2, 2]));

        assert_eq!(single(&image).data(), [1, 1]);
    }

    #[test]
    fn unmasked_bytes_are_copied_into_a_masked_earlier_segment() {
        let mut image = Image::new();
        image.merge(masked(0x100, &[0, 0, 0], &[0, 0, 0]));
        image.merge(unmasked(0x101, &[7]));

        assert_eq!(single(&image).data(), [0, 7, 0]);
        assert_eq!(single(&image).mask(), Some(&[0, 0xFF, 0][..]));
    }

    #[test]
    fn masked_contribution_never_overwrites_unmasked_bytes() {
        let mut image = Image::new();
        image.merge(unmasked(0x100, &[1, 2, 3]));
        image.merge(masked(0x101, &[9], &[0xFF]));

        assert_eq!(single(&image).data(), [1, 2, 3]);
        assert_eq!(single(&image).mask(), None);
    }

    #[test]
    fn masked_contributions_or_their_defined_bits() {
        let mut image = Image::new();
        image.merge(masked(0x100, &[0xA0, 0x55], &[0xF0, 0x00]));
        image.merge(masked(0x100, &[0x0B, 0xAA], &[0x0F, 0x00]));

        // Defined bits combine; where neither defines a bit the data ORs and
        // stays undefined.
        assert_eq!(single(&image).data(), [0xAB, 0xFF]);
        assert_eq!(single(&image).mask(), Some(&[0xFF, 0x00][..]));
    }

    #[test]
    fn extending_an_unmasked_segment_with_a_masked_one_ors_into_it() {
        let mut image = Image::new();
        image.merge(unmasked(0x100, &[0x10, 0x10]));
        image.merge(masked(0x101, &[0x01, 0x22], &[0x0F, 0xF0]));

        // The unmasked segment first gets FF over its own bytes, so the
        // masked later segment's defined bits OR into the shared byte.
        let segment = single(&image);

        assert_eq!(segment.data(), [0x10, 0x11, 0x22]);
        assert_eq!(segment.mask(), Some(&[0xFF, 0xFF, 0xF0][..]));
    }

    #[test]
    fn tail_of_an_unmasked_later_segment_is_fully_defined() {
        let mut image = Image::new();
        image.merge(masked(0x100, &[1, 2], &[0, 0]));
        image.merge(unmasked(0x101, &[3, 4]));

        assert_eq!(single(&image).data(), [1, 3, 4]);
        assert_eq!(single(&image).mask(), Some(&[0, 0xFF, 0xFF][..]));
    }

    #[test]
    fn zero_canvas_does_not_overwrite_product_data() {
        let mut image = Image::new();
        image.merge(unmasked(0x100, &[0x12, 0x34]));
        image.merge(Segment::canvas(memory(0x100), 4));

        let segment = single(&image);

        assert_eq!(segment.data(), [0x12, 0x34, 0, 0]);
        assert_eq!(segment.mask(), Some(&[0xFF, 0xFF, 0, 0][..]));
    }

    // ------------------------------------------------------------------
    // Coalescing scope
    // ------------------------------------------------------------------

    #[test]
    fn merge_joins_every_segment_a_wide_segment_covers() {
        let mut image = Image::new();
        image.merge(unmasked(0x100, &[1]));
        image.merge(unmasked(0x104, &[2]));
        image.merge(unmasked(0x108, &[3]));
        image.merge(masked(0x0FF, &[0; 12], &[0; 12]));

        assert_eq!(single(&image).location().start(), 0x0FF);
        assert_eq!(single(&image).size(), 12);
    }

    #[test]
    fn merge_ignores_empty_segments_and_other_address_spaces() {
        let mut image = Image::new();
        image.merge(unmasked(0x100, &[]));
        image.merge(unmasked(0x100, &[1, 1]));
        image.merge(Segment::unmasked(ResourceLocation::system_property(0, 0x100, 0x100), vec![2, 2]));

        assert_eq!(image.len(), 2);
    }

    #[test]
    fn element_count_segments_never_coalesce() {
        let count = ResourceLocation::property(11, 0, 53, crate::location::PROPERTY_COUNT_START);
        let mut image = Image::new();
        image.merge(Segment::unmasked(count, vec![0, 1]));
        image.merge(Segment::unmasked(ResourceLocation::property(11, 0, 53, 0), vec![9; 4]));

        assert_eq!(image.len(), 2);
        assert_eq!(image.find(&count), Some(1));
        assert_eq!(image.add(Segment::unmasked(count, vec![0, 2])), Ok(()));
        assert_eq!(image.len(), 3);
    }

    #[test]
    fn add_refuses_overlap() {
        let mut image = Image::new();
        image.add(unmasked(0x100, &[1, 1])).unwrap();

        assert_eq!(image.add(unmasked(0x101, &[2])), Err(ImageError::Overlap { location: memory(0x101) }));
        assert_eq!(image.add(unmasked(0x102, &[2])), Ok(()));
    }

    // ------------------------------------------------------------------
    // Adjacency
    // ------------------------------------------------------------------

    #[test]
    fn combine_adjacent_treats_a_missing_mask_as_all_ff() {
        let mut image = Image::new();
        image.merge(unmasked(0x100, &[1, 2]));
        image.merge(masked(0x102, &[3], &[0x0F]));
        image.merge(unmasked(0x104, &[4]));
        image.combine_adjacent();

        assert_eq!(image.len(), 2);
        assert_eq!(image.segments()[0].data(), [1, 2, 3]);
        assert_eq!(image.segments()[0].mask(), Some(&[0xFF, 0xFF, 0x0F][..]));
        assert_eq!(image.segments()[1].mask(), None);
    }

    #[test]
    fn combine_adjacent_keeps_unmasked_runs_unmasked() {
        let mut image = Image::new();
        image.merge(unmasked(0x100, &[1]));
        image.merge(unmasked(0x101, &[2]));
        image.merge(masked(0x102, &[3], &[0]));
        image.combine_adjacent();

        assert_eq!(single(&image).data(), [1, 2, 3]);
        assert_eq!(single(&image).mask(), Some(&[0xFF, 0xFF, 0][..]));
    }

    // ------------------------------------------------------------------
    // Lookup
    // ------------------------------------------------------------------

    #[test]
    fn find_matches_equal_start_or_containment() {
        let mut image = Image::new();
        image.merge(unmasked(0x100, &[0; 4]));
        image.merge(unmasked(0x200, &[0; 4]));

        assert_eq!(image.find(&memory(0x100)), Some(0));
        assert_eq!(image.find(&memory(0x103)), Some(0));
        assert_eq!(image.find(&memory(0x104)), None);
        assert_eq!(image.find(&memory(0x200)), Some(1));
        assert_eq!(image.find_covering(&ImageRange::new(memory(0x101), 3)), Some(0));
        assert_eq!(image.find_covering(&ImageRange::new(memory(0x101), 4)), None);
    }

    #[test]
    fn find_either_view_retries_the_other_application_object_view() {
        let mut image = Image::new();
        image.merge(Segment::unmasked(ResourceLocation::app_property(0, 13, 0), vec![0; 5]));

        let indexed = ResourceLocation::system_property(6, 13, 0);

        assert_eq!(image.find_either_view(&indexed, 6), Some((0, ResourceLocation::app_property(0, 13, 0))));
        assert_eq!(image.find_either_view(&ResourceLocation::system_property(5, 13, 0), 6), None);

        let mut indexed_image = Image::new();
        indexed_image.merge(Segment::unmasked(indexed, vec![0; 5]));

        assert_eq!(indexed_image.find_either_view(&ResourceLocation::app_property(0, 13, 0), 6), Some((0, indexed)));
    }

    #[test]
    fn find_or_add_creates_and_grows_canvases() {
        let mut image = Image::new();
        let index = image.find_or_add(&memory(0x100), 2).unwrap();

        assert_eq!(image.segments()[index], Segment::canvas(memory(0x100), 2));

        image.segments[0].set_bytes(0x100, &[1, 2]).unwrap();
        image.find_or_add(&memory(0x101), 3).unwrap();

        assert_eq!(single(&image).data(), [1, 2, 0, 0]);
        assert_eq!(single(&image).mask(), Some(&[0xFF, 0xFF, 0, 0][..]));

        assert_eq!(image.find_or_add(&memory(0x200), 0), Err(ImageError::Empty { location: memory(0x200) }));
    }

    // ------------------------------------------------------------------
    // Byte operations
    // ------------------------------------------------------------------

    #[test]
    fn byte_operations_address_absolute_bytes() {
        let mut segment = Segment::canvas(memory(0x100), 4);
        segment.set_word(0x100, 0x1234).unwrap();
        segment.merge_byte(0x102, 0xA5, 0x38).unwrap();
        segment.set_byte_masked(0x103, 0x80, 0x80).unwrap();

        assert_eq!(segment.data(), [0x12, 0x34, 0x20, 0x80]);
        assert_eq!(segment.mask(), Some(&[0xFF, 0xFF, 0x38, 0x80][..]));

        segment.invalidate(0x100, 2).unwrap();
        segment.validate(0x102, 1).unwrap();

        assert_eq!(segment.mask(), Some(&[0, 0, 0xFF, 0x80][..]));
        assert_eq!(segment.data(), [0x12, 0x34, 0x20, 0x80]);
    }

    #[test]
    fn byte_operations_refuse_unmasked_segments_and_foreign_bytes() {
        let mut segment = unmasked(0x100, &[0; 2]);
        assert_eq!(segment.set_byte(0x100, 1), Err(ImageError::Unmasked { location: memory(0x100) }));

        let mut canvas = Segment::canvas(memory(0x100), 2);
        assert!(matches!(canvas.set_word(0x101, 1), Err(ImageError::OutOfRange { .. })));
        assert!(matches!(canvas.set_byte(0x0FF, 1), Err(ImageError::OutOfRange { .. })));
    }
}
