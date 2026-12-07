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

use super::{LoadError, Target, path_apdu};
use crate::access::{Credential, DeviceManagement};
use crate::interp::{PropertyTypes, Session};
use crate::path::{CommunicationPath, Domain};
use crate::provider::{Device, Parameter};
use crate::state::DeviceProgrammingState;
use crate::{AddressSpace, ResourceLocation};
use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::product::{CustomerAdjustableParameterBehavior, ParameterByteOrder};

/// The device whose adjusted parameters are to be read.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct ReadRequest<'a> {
    /// The configured device, from the provider.
    pub device: &'a Device,
    pub master_data: &'a MasterData,
    /// The couplers between the tool's interface and the device.
    pub path: &'a CommunicationPath,
    /// The medium and domain of the tool's interface, where the caller
    /// knows them ([`Self::with_interface`]). Without them a device on RF
    /// is never taken to be reached by radio, and the tool is on RF only
    /// where the path first passes a coupler upwards from RF.
    pub local: Option<Domain>,
}

impl<'a> ReadRequest<'a> {
    pub fn new(device: &'a Device, master_data: &'a MasterData, path: &'a CommunicationPath) -> Self {
        Self { device, master_data, path, local: None }
    }

    /// The same request from a tool whose interface is on `local`.
    #[must_use]
    pub fn with_interface(mut self, local: Domain) -> Self {
        self.local = Some(local);
        self
    }
}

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

/// Read the parameters of `request`'s device that its user may have
/// changed on the device. `state` says how to reach it.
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
pub async fn read_device<D: DeviceManagement>(
    device: &mut D,
    request: ReadRequest<'_>,
    state: &DeviceProgrammingState,
) -> super::TaskOutcome<Vec<AdjustedParameter>> {
    if let Some(reason) = request.device.programmability.unreachable() {
        return super::TaskOutcome::unsent(Err(crate::BuildError::Unprogrammable(reason).into()));
    }

    let adjustable = adjustable_parameters(request.device);
    if adjustable.is_empty() {
        return super::TaskOutcome::unsent(Ok(Vec::new()));
    }

    super::prepare_bus(device, &request.device.product_quirks()).await;

    let mut bounded = path_apdu::Bounded::new(
        device,
        &request.path.couplers,
        request.master_data,
        request.device,
        crate::access::Tool::of(request.local, &request.path.couplers),
    );
    let result = read(&mut bounded, request, state, &adjustable).await;

    // A failed read leaves the device's connection closed, as a completed
    // one does.
    bounded.close_after(result.is_err()).await;
    let coupler_lengths = bounded.take_reported();

    super::TaskOutcome { result, coupler_lengths, association_entry_size: None }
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
fn field_length(parameter: &Parameter) -> u32 {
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

async fn read<D: DeviceManagement>(
    device: &mut D,
    request: ReadRequest<'_>,
    state: &DeviceProgrammingState,
    adjustable: &[&Parameter],
) -> Result<Vec<AdjustedParameter>, LoadError> {
    // A device left with a tool key is read securely under it.
    let credential =
        state.loaded_key.key().map_or(Credential::Plain, |key| Credential::secure(*key, state.serial_number));

    let facts = device.connect(false, &credential).await?;
    let mask = crate::interp::device_mask_id(device, facts).await?;
    let profile = crate::build::device_profile(request.master_data, &mask, request.device)
        .map_err(|source| LoadError::Profile { mask: mask.clone(), source })?;
    let management_style = crate::interp::management_style(device, &profile, facts.max_apdu).await;

    if credential.is_secure() {
        device.synchronize().await?;
    }

    let mut session = Session::new(credential);
    session.connected(facts);
    session.management_style = management_style;
    session.quirks = request.device.product_quirks();
    session.individual_address = Some(request.device.individual_address);
    session.memory_little_endian = request.device.memory_little_endian();

    let property_types = PropertyTypes::from_master_data(request.master_data);
    let mut target = Target::new(device, &profile, &property_types, session);

    let mut read = Vec::new();

    for (location, length) in runs(adjustable) {
        read.push((location, target.read_resource(&location, length).await?));
    }

    target.device.disconnect().await?;

    // A numeric value is stored in the program's byte order and reported in
    // the order a configuration gives it, most significant octet first.
    let little_endian = request
        .device
        .applications
        .first()
        .is_some_and(|first| first.options.parameter_byte_order().value == ParameterByteOrder::LittleEndian);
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
            let mut value = field(parameter, &octets[at..at + length]);

            if parameter.byte_ordered && little_endian {
                value.reverse();
            }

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
