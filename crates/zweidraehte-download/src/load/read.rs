//! Read user-adjustable parameter values from a device.
//!
//! Some products let their user change parameters on the device: a
//! schedule entered at its display, a set point turned at its knob. Such a
//! parameter is marked in the product (`CustomerAdjustable`), and a
//! product that wants the tool to fetch these values says so
//! (`CustomerAdjustableParameters="Sync"`). The task reads them back, so
//! that the project can be brought up to what the device holds before the
//! next load would overwrite it.
//!
//! Nothing is written. The device is reached under the tool key it was
//! last left with and no other, and is not authorized, as for a
//! comparison.
//!
//! ```text
//! parameters marked adjustable, by place
//!   -> the octets each one's field touches, runs that touch joined
//!   -> one read a run
//!   -> each parameter's field cut out of what was read
//! ```
//!
//! Return the raw bits of each parameter in its storage representation. A caller
//! with the product's type definition can use [`crate::provider::decode_value`] to
//! convert them to a typed value.

use super::record::Record;
use super::task::{DeviceTask, TaskRequest};
use super::{LoadError, link};
use crate::access::{DeviceManagement, ToolAccess};
use crate::interp::Session;
use crate::provider::{Application, Device, Parameter};
use crate::state::DeviceProgrammingState;
use crate::{AddressSpace, Image, ImageRange, ResourceLocation};
use zweidraehte_ets_files::product::{CustomerAdjustableParameterBehavior, ParameterByteOrder};

/// One parameter as the device holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AdjustedParameter {
    /// The parameter's ID in the product, as in
    /// [`Parameter::id`](crate::provider::Parameter::id).
    pub id: String,
    /// The value in the form of
    /// [`Parameter::value`](crate::provider::Parameter::value): the bits of
    /// the field, most significant first, in as many octets as they take.
    pub value: Vec<u8>,
}

/// Read the parameters of a device that its user may have changed on the
/// device. The state the task starts from says how to reach it.
///
/// A product that does not ask for this, or has no such parameter, is
/// answered with nothing, and nothing is sent.
///
/// # Errors
///
/// Any failure of the connection or of a read. A profile that does not
/// exist for the device's mask.
// TODO: raw data parameters, whose stored length precedes them in memory;
// they are left out, and no product seen marks one as adjustable where it
// also asks to be read.
// TODO: the list holds every stored parameter of the device, also one the
// configuration has switched off; a tool that reads only the active ones
// asks for fewer octets.
#[derive(Debug, Clone, Copy, Default)]
pub struct Read;

impl super::task::sealed::Sealed for Read {}

impl DeviceTask for Read {
    type Output = Vec<AdjustedParameter>;

    fn before_bus(
        &self,
        request: &TaskRequest<'_>,
        _record: &mut Record,
    ) -> Option<Result<Vec<AdjustedParameter>, LoadError>> {
        if let Some(unreachable) = request.unreachable() {
            return Some(Err(unreachable));
        }

        adjustable_parameters(request.device).is_empty().then(|| Ok(Vec::new()))
    }

    async fn perform<D: ToolAccess>(
        self,
        link: &mut link::DeviceLink<'_, D>,
        record: &mut Record,
    ) -> Result<Vec<AdjustedParameter>, LoadError> {
        let request = link.request();
        let adjustable = adjustable_parameters(request.device);

        read(link, request, record.state(), &adjustable).await
    }
}

/// Select adjustable parameters from the first application in storage order when the
/// product requests readback.
fn adjustable_parameters(device: &Device) -> Vec<&Parameter> {
    let Some(first) = device.applications.first() else { return Vec::new() };

    if first.options.customer_adjustable_parameters() != Some(CustomerAdjustableParameterBehavior::Sync) {
        return Vec::new();
    }

    let mut adjustable: Vec<&Parameter> = first
        .parameters
        .iter()
        .filter(|parameter| {
            parameter.customer_adjustable
                && parameter.raw_capacity.is_none()
                && parameter.size_bits != 0
                && parameter.location.space() != AddressSpace::None
        })
        .collect();
    adjustable.sort_by_key(|parameter| (parameter.location, parameter.bit_offset));

    adjustable
}

/// The octets a parameter's field touches.
pub(super) fn field_length(parameter: &Parameter) -> u32 {
    (u32::from(parameter.bit_offset) + u32::from(parameter.size_bits)).div_ceil(8)
}

/// The runs of octets to read for `parameters`, which are in order of
/// place: each parameter's field, with fields that touch or overlap joined
/// into one run, so that neighbours share a read.
fn runs(parameters: &[&Parameter]) -> Vec<(ResourceLocation, u32)> {
    let mut runs: Vec<(ResourceLocation, u32)> = Vec::new();

    for parameter in parameters {
        let (location, length) = (parameter.location, field_length(parameter));

        match runs.last_mut() {
            // The same space and object, and no gap between the two.
            Some((start, covered))
                if start.with_start(location.start()) == location
                    && location.start() >= start.start()
                    && location.start() - start.start() <= *covered =>
            {
                *covered = (*covered).max(location.start() - start.start() + length);
            }
            _ => runs.push((location, length)),
        }
    }

    runs
}

/// Extract the parameter's `size_bits` bits from `octets` starting at `bit_offset`,
/// counted from the most significant bit. Right-align the result in the minimum
/// number of bytes, reversing the builder's field placement.
fn field(parameter: &Parameter, octets: &[u8]) -> Vec<u8> {
    let (offset, size) = (usize::from(parameter.bit_offset), usize::from(parameter.size_bits));
    let mut value = vec![0u8; size.div_ceil(8)];
    let lead = value.len() * 8 - size;

    for bit in 0..size {
        let source = offset + bit;

        if octets[source / 8] & (0x80 >> (source % 8)) != 0 {
            let target = lead + bit;
            value[target / 8] |= 0x80 >> (target % 8);
        }
    }

    value
}

/// Whether the program stores numbers with their least significant octet first.
fn is_little_endian(application: &Application) -> bool {
    application.options.parameter_byte_order().value == ParameterByteOrder::LittleEndian
}

/// The value in `octets`, which the parameter's field touches. A number is
/// stored in the byte order of the program and comes back as a configuration
/// gives it, with the most significant octet first.
fn stored_value(parameter: &Parameter, octets: &[u8], little_endian: bool) -> Vec<u8> {
    let mut value = field(parameter, octets);

    if parameter.byte_ordered && little_endian {
        value.reverse();
    }

    value
}

/// The parameters of the first application whose whole field `held` has as
/// valid. `locate` gives the places where the image may have a location.
///
/// Raw data is left out, as in [`Read`], and so is what lies in one of the
/// `excluded` ranges.
pub(super) fn held_parameters(
    device: &Device,
    held: &Image,
    excluded: &[ImageRange],
    locate: impl Fn(ResourceLocation) -> [ResourceLocation; 3],
) -> Vec<AdjustedParameter> {
    let Some(first) = device.applications.first() else { return Vec::new() };
    let little_endian = is_little_endian(first);

    let stored = first.parameters.iter().filter(|parameter| {
        parameter.raw_capacity.is_none() && parameter.size_bits != 0 && parameter.location.space() != AddressSpace::None
    });

    stored
        .filter_map(|parameter| {
            let length = field_length(parameter);
            let octets = ImageRange::new(parameter.location, length);
            if excluded.iter().any(|range| range.overlaps(&octets)) {
                return None;
            }

            let (place, segment) = locate(parameter.location)
                .into_iter()
                .find_map(|place| Some((place, held.covering(place, length)?)))?;

            let at = (place.start() - segment.location().start()) as usize;
            let field = at..at + length as usize;
            if segment.mask().is_some_and(|mask| mask[field.clone()].contains(&0)) {
                return None;
            }

            let value = stored_value(parameter, &segment.data()[field], little_endian);

            Some(AdjustedParameter { id: parameter.id.clone(), value })
        })
        .collect()
}

async fn read<D: ToolAccess>(
    device: &mut link::DeviceLink<'_, D>,
    request: TaskRequest<'_>,
    state: &DeviceProgrammingState,
    adjustable: &[&Parameter],
) -> Result<Vec<AdjustedParameter>, LoadError> {
    // A device left with a tool key is read securely under it.
    let session = Session::of(request.device, state.credential()).at(request.device.individual_address);
    let mut target = device.open(session).await?;

    let mut read = Vec::new();
    for (location, length) in runs(adjustable) {
        read.push((location, target.read_resource(&location, length).await?));
    }

    target.device.disconnect().await?;

    let little_endian = request.device.applications.first().is_some_and(is_little_endian);
    let values = adjustable
        .iter()
        .filter_map(|parameter| {
            let length = field_length(parameter) as usize;

            // The run that holds the field: it was made to.
            let (start, octets) = read.iter().find(|(start, octets)| {
                start.with_start(parameter.location.start()) == parameter.location
                    && parameter.location.start() >= start.start()
                    && (parameter.location.start() - start.start()) as usize + length <= octets.len()
            })?;

            let at = (parameter.location.start() - start.start()) as usize;
            let value = stored_value(parameter, &octets[at..at + length], little_endian);

            Some(AdjustedParameter { id: parameter.id.clone(), value })
        })
        .collect();

    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parameter(start: u32, bit_offset: u8, size_bits: u16) -> Parameter {
        Parameter {
            id: format!("P-{start:X}-{bit_offset}"),
            location: ResourceLocation::standard_memory(start),
            bit_offset,
            size_bits,
            value: None,
            byte_ordered: false,
            raw_capacity: None,
            customer_adjustable: true,
        }
    }

    #[test]
    fn fields_that_touch_share_a_read_and_others_do_not() {
        let fields = [
            parameter(0x100, 0, 8),
            // Two fields of one octet, and one that runs on into the next.
            parameter(0x101, 0, 4),
            parameter(0x101, 4, 4),
            parameter(0x102, 4, 12),
            // A gap of one octet starts another run.
            parameter(0x105, 0, 16),
            // Another object's memory is another run, whatever its offset.
            Parameter { location: ResourceLocation::relative_memory(4, 0x107), ..parameter(0, 0, 8) },
        ];
        let by_place: Vec<&Parameter> = fields.iter().collect();

        assert_eq!(runs(&by_place), [
            (ResourceLocation::standard_memory(0x100), 4),
            (ResourceLocation::standard_memory(0x105), 2),
            (ResourceLocation::relative_memory(4, 0x107), 1),
        ]);
    }

    #[test]
    fn a_field_is_cut_out_of_its_octets_as_a_build_put_it_in() {
        // Whole octets.
        assert_eq!(field(&parameter(0, 0, 16), &[0x12, 0x34]), [0x12, 0x34]);

        // The low nibble of one octet, and the high one.
        assert_eq!(field(&parameter(0, 4, 4), &[0xA5]), [0x05]);
        assert_eq!(field(&parameter(0, 0, 4), &[0xA5]), [0x0A]);

        // Twelve bits across two octets, right-aligned in two.
        assert_eq!(field(&parameter(0, 4, 12), &[0xFA, 0xBC]), [0x0A, 0xBC]);

        // One bit in the middle.
        assert_eq!(field(&parameter(0, 3, 1), &[0b0001_0000]), [1]);
        assert_eq!(field(&parameter(0, 3, 1), &[0b1110_1111]), [0]);
    }
}
