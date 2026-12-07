//! Task 5: parameters.
//!
//! Each stored value is placed at its location in write order, so a later
//! record overwrites an earlier one's bits. A field spans
//! `ceil((bit_offset + size_bits) / 8)` bytes; bit offsets count from the
//! most significant bit of the first byte. Writing a field replaces only its
//! bits but marks the whole bytes valid, background bits included. A value
//! without bytes (native null) marks its bytes valid without changing them.
//!
//! Raw data in memory is framed by a four-byte length; in a property it
//! has no frame and sets the property's element count instead.

use zweidraehte_ets_files::product::ParameterByteOrder;

use super::{BuildError, Builder};
use crate::DownloadOptions;
use crate::image::Segment;
use crate::location::{AddressSpace, ImageRange, ResourceLocation};
use crate::provider::Parameter;

impl Builder<'_> {
    pub(super) fn apply_parameters(&mut self) -> Result<(), BuildError> {
        if !self.parameters() {
            return Ok(());
        }

        for application in self.applications() {
            let little_endian = match application.options.parameter_byte_order().value {
                ParameterByteOrder::BigEndian => false,
                ParameterByteOrder::LittleEndian => true,
                ParameterByteOrder::Unknown(order) => {
                    return Err(BuildError::Unsupported(format!("parameter byte order {order}")));
                }
            };

            let used_bits_only = self.input.device.quirks_of(application).has(crate::Quirk::MarkOnlyUsedBitsValid);
            let exclude_adjustable = self.options.contains(DownloadOptions::EXCLUDE_CUSTOMER_ADJUSTABLE);

            for parameter in &application.parameters {
                if exclude_adjustable && parameter.customer_adjustable {
                    self.leave_out(parameter)?;
                } else {
                    self.apply_parameter(parameter, little_endian, used_bits_only)?;
                }
            }
        }

        Ok(())
    }

    /// Exclude a user-adjustable parameter from the expected image so a later
    /// download preserves the value set on the device.
    ///
    /// A parameter with a value has the octets of its declared field marked
    /// as not held, whole octets, also where other parameters keep bits in
    /// them. A parameter applied after it marks them as held again, so what
    /// such an octet ends up as follows the order the parameters are stored
    /// in. A parameter without a value is skipped: it would only have marked
    /// its octets as held.
    ///
    /// The field is its declared width here, with the four octets of a
    /// length in front of raw data in memory, where a value that is applied
    /// is as long as it is.
    fn leave_out(&mut self, parameter: &Parameter) -> Result<(), BuildError> {
        if parameter.location.space() == AddressSpace::None || parameter.value.is_none() {
            return Ok(());
        }

        let location = self.image_location(parameter.location);
        let framed = parameter.raw_capacity.is_some() && !location.space().is_property();
        let length =
            (u32::from(parameter.bit_offset) + u32::from(parameter.size_bits)).div_ceil(8) + if framed { 4 } else { 0 };

        // Only what the image holds can be marked; a field outside it was
        // never claimed.
        let Some(segment) = self.image.covering_mut(location, length) else { return Ok(()) };

        segment.invalidate(location.start(), length)?;

        Ok(())
    }

    fn apply_parameter(
        &mut self,
        parameter: &Parameter,
        little_endian: bool,
        used_bits_only: bool,
    ) -> Result<(), BuildError> {
        // A declared width of zero still places a byte-aligned value at its own
        // length, as the provider sizes such fields by their value.
        if parameter.location.space() == AddressSpace::None {
            return Ok(());
        }

        let location = self.image_location(parameter.location);
        let in_property = location.space().is_property();

        // Raw data has its own framing; it occupies whole bytes.
        if let Some(capacity) = parameter.raw_capacity {
            return self.apply_raw(parameter, location, capacity, little_endian);
        }

        let bit_offset = u32::from(parameter.bit_offset);

        // A byte-aligned field is as long as its value: a text may fill only a
        // prefix of its declared storage, and the rest keeps its bytes.
        let size_bits = match &parameter.value {
            Some(value) if bit_offset == 0 && parameter.size_bits.is_multiple_of(8) => value.len() as u32 * 8,
            _ => u32::from(parameter.size_bits),
        };
        if size_bits == 0 {
            return Ok(());
        }

        let length = (bit_offset + size_bits).div_ceil(8);
        let index = self.covering_segment(location, length, in_property)?;
        let segment = self.image.get_mut(index).expect("covering segments exist");

        let Some(value) = &parameter.value else {
            segment.validate(location.start(), length)?;

            return Ok(());
        };

        let mut value = value.clone();

        if parameter.byte_ordered && little_endian {
            value.reverse();
        }

        let (bytes, field_masks) = place_bits(&value, bit_offset, size_bits);

        for (offset, (byte, field_mask)) in bytes.into_iter().zip(field_masks).enumerate() {
            let address = location.start() + offset as u32;
            segment.merge_byte(address, byte, field_mask)?;

            if !used_bits_only {
                segment.validate(address, 1)?;
            }
        }

        Ok(())
    }
}

/// Pack `value` at `bit_offset` and return the bytes and corresponding field masks.
///
/// `value` is big-endian; its low `size_bits` bits are the field. Values
/// shorter than the field are zero-extended at the top.
fn place_bits(value: &[u8], bit_offset: u32, size_bits: u32) -> (Vec<u8>, Vec<u8>) {
    let length = (bit_offset + size_bits).div_ceil(8) as usize;
    let mut bytes = vec![0u8; length];
    let mut masks = vec![0u8; length];
    let available = value.len() as u32 * 8;

    for bit in 0..size_bits {
        // Bit `bit` of the field, counted from its most significant bit.
        let source = (available + bit).checked_sub(size_bits);
        let set = source.is_some_and(|source| value[(source / 8) as usize] & (0x80 >> (source % 8)) != 0);

        let target = bit_offset + bit;
        let byte_mask = 0x80 >> (target % 8);
        masks[(target / 8) as usize] |= byte_mask;

        if set {
            bytes[(target / 8) as usize] |= byte_mask;
        }
    }

    (bytes, masks)
}

impl Builder<'_> {
    fn apply_raw(
        &mut self,
        parameter: &Parameter,
        location: ResourceLocation,
        capacity: u32,
        little_endian: bool,
    ) -> Result<(), BuildError> {
        if parameter.bit_offset != 0 {
            return Err(BuildError::ProductData(format!("raw parameter {} is not byte-aligned", parameter.id)));
        }

        let payload = parameter.value.as_deref().unwrap_or_default();
        if payload.len() as u64 > u64::from(capacity) {
            return Err(BuildError::ProductData(format!(
                "raw parameter {} of {} bytes exceeds its capacity of {capacity}",
                parameter.id,
                payload.len()
            )));
        }

        if !location.space().is_property() {
            // The length prefix and the actual payload; the unused capacity keeps
            // the device's bytes.
            let length = payload.len() as u32;
            let mut framed = if little_endian { length.to_le_bytes() } else { length.to_be_bytes() }.to_vec();
            framed.extend_from_slice(payload);

            let index = self.covering_segment(location, framed.len() as u32, false)?;
            self.image.get_mut(index).expect("covering segments exist").set_bytes(location.start(), &framed)?;

            return Ok(());
        }

        let width = u32::from(self.profile().property_element_size(&location)).max(1);
        let existed = self.image.find_covering(&ImageRange::new(location, capacity.max(1))).is_some();
        let index = self.covering_segment(location, capacity.max(1), true)?;

        if !payload.is_empty() {
            self.image.get_mut(index).expect("covering segments exist").set_bytes(location.start(), payload)?;
        }

        // A newly created buffer comes with its element count. The count is
        // updated wherever one exists, even for an empty value.
        let count_location = location.property_count().expect("property locations have a count");

        if !existed && self.image.find(&count_location).is_none() {
            self.image.merge(Segment::canvas(count_location, 2));
        }

        if let Some(count_index) = self.image.find(&count_location) {
            // TODO: the count's width follows the property's declared type; two
            // bytes cover every product seen so far.
            let count = u16::try_from(payload.len() as u32 / width).map_err(|_| {
                BuildError::ProductData(format!("raw parameter {} has more than 65535 elements", parameter.id))
            })?;
            self.image.get_mut(count_index).expect("found segments exist").set_word(count_location.start(), count)?;
        }

        Ok(())
    }

    /// The segment holding `length` bytes at `location`, merging a canvas when
    /// none does.
    ///
    /// A property canvas starts at byte zero of the property, so it includes
    /// the bytes before the field, and ends at a whole element.
    fn covering_segment(
        &mut self,
        location: ResourceLocation,
        length: u32,
        in_property: bool,
    ) -> Result<usize, BuildError> {
        if let Some(index) = self.image.find_covering(&ImageRange::new(location, length)) {
            return Ok(index);
        }

        let canvas = if in_property {
            let width = u32::from(self.profile().property_element_size(&location)).max(1);
            let end = (location.start() + length).div_ceil(width) * width;

            // A field inside a property builds on what the device holds there
            // from the factory. A field at the property's very start builds
            // on zeros.
            match location.start() {
                0 => Segment::canvas(location, end),
                _ => self.property_canvas(location.with_start(0), end),
            }
        } else {
            Segment::canvas(location, length)
        };

        self.image.merge(canvas);
        self.image
            .find_covering(&ImageRange::new(location, length))
            .ok_or_else(|| BuildError::ProductData(format!("no segment covers the parameter at {location:?}")))
    }
}

#[cfg(test)]
mod tests {
    use super::place_bits;

    #[test]
    fn fields_place_from_the_most_significant_bit() {
        // Three bits at offset 2: `--xxx---`.
        assert_eq!(place_bits(&[0b101], 2, 3), (vec![0b0010_1000], vec![0b0011_1000]));

        // Twelve bits at offset 6 span three bytes.
        assert_eq!(
            place_bits(&[0x0A, 0xBC], 6, 12),
            (vec![0b0000_0010, 0b1010_1111, 0b0000_0000], vec![0b0000_0011, 0xFF, 0b1100_0000])
        );

        // Whole bytes.
        assert_eq!(place_bits(&[0x12, 0x34], 0, 16), (vec![0x12, 0x34], vec![0xFF, 0xFF]));

        // A short value is zero-extended.
        assert_eq!(place_bits(&[0x01], 0, 16), (vec![0x00, 0x01], vec![0xFF, 0xFF]));
    }
}
