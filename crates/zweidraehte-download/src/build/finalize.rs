//! Tasks 15 and 16, and the final image.

use zweidraehte_ets_files::schema::{LdCtrlMasterReset, LdCtrlWriteMem, LoadControl};

use super::{BuildError, Builder, control};
use crate::location::{AddressSpace, ResourceLocation};
use std::sync::Arc;

use crate::factory::Restored;
use crate::procedure::{Control, InternalAction, Procedure};
use crate::profile::{ResourceFlavour, ResourceName};
use crate::{AppliesTo, Image, Segment};

impl Builder<'_> {
    /// Task 15: adapt the procedure to a partial download and normalize it.
    pub(super) fn finalize_procedure(&mut self) -> Result<(), BuildError> {
        let full = self.full();
        let parameters = self.parameters();
        let group = self.group_communication();
        let has_second = self.second().is_some();
        let profile = self.profile();
        let confirmed_restart = profile.supports_confirmed_restart();

        // Step 2 reads the image before the procedure is borrowed.
        let group_parameters_write = if group && !parameters {
            self.procedure.as_ref().and_then(|procedure| {
                procedure.find_first(|control| {
                    matches!(control.as_record(), Some(LoadControl::LdCtrlWriteProp(write))
                        if write.obj_idx.is_none() && write.obj_type == Some(9) && write.prop_id == 52)
                })
            })
        } else {
            None
        };

        let removable_group_write = group_parameters_write.filter(|cursor| {
            let procedure = self.procedure.as_ref().expect("a cursor implies a procedure");

            let Some(LoadControl::LdCtrlWriteProp(write)) = procedure.get(*cursor).and_then(Control::as_record) else {
                return false;
            };

            let location = ResourceLocation::property(9, write.occurrence.unwrap_or(0), 52, 0);

            match self.image.find(&location).and_then(|index| self.image.get(index)) {
                None => true,
                Some(segment) => {
                    segment.is_empty() || segment.mask().is_none_or(|mask| mask.iter().all(|byte| *byte == 0))
                }
            }
        });

        // Step 4 asks the self which factory segments are the object table.
        let factory = self.factory();
        let object_table: Vec<ResourceLocation> = factory
            .into_iter()
            .flat_map(|factory| factory.image.iter())
            .map(|held| *held.location())
            .filter(|location| self.is_object_table(location))
            .collect();

        let Some(procedure) = self.procedure.as_mut() else { return Ok(()) };

        // 1. Partial downloads convert `auto` controls.
        if !full {
            convert_auto_controls(procedure, profile, parameters, group, has_second);
        }

        // 2. A group-only download drops the application's group parameter
        // write when there is nothing to write.
        if let Some(cursor) = removable_group_write {
            procedure.remove(cursor);
        }

        // 3. A parameter download to a device without a second application
        // leaves out the controls of the object a second one would have.
        if parameters
            && !full
            && !has_second
            && let Some(object) = profile.second_program_object()
        {
            procedure.retain(|control| !addresses_object(control, object));
        }

        // 4. A master reset to factory data makes the device hold what it
        // left the factory with: the parameters (erase code 5), the links (6)
        // or both (7). Right after such a reset the download checks that and
        // from then on leaves out what the device has.
        if let Some(factory) = factory {
            let mut cursor = procedure.begin();

            while let Some(control) = procedure.get(cursor) {
                let reset = match control.as_record() {
                    Some(LoadControl::LdCtrlMasterReset(reset)) if reset.channel_number == 0 => Some(reset.erase_code),
                    _ => None,
                };

                cursor.advance();

                let Some(erase_code @ 5..=7) = reset else { continue };

                let restored = factory
                    .image
                    .iter()
                    .filter(|held| match object_table.contains(held.location()) {
                        true => erase_code != 5,
                        false => erase_code != 6,
                    })
                    .cloned()
                    .collect();
                let restored = Restored { proof: factory.proof.clone(), segments: restored };
                procedure.insert(
                    &mut cursor,
                    Control::internal(InternalAction::FactoryDataOptimization {
                        erase_code,
                        restored: Arc::new(restored),
                    }),
                );
            }
        }

        // 5. Connection bracketing.
        procedure.correct_anomalies()?;

        // 6. Devices that confirm restarts restart through a master reset.
        if confirmed_restart {
            for control in procedure.controls_mut() {
                if control.is_restart() {
                    *control = super::control(master_reset());
                }
            }
        }

        Ok(())
    }
}

fn master_reset() -> LoadControl {
    LoadControl::LdCtrlMasterReset(LdCtrlMasterReset { erase_code: 1, channel_number: 0, ..Default::default() })
}

/// Whether `control` addresses the interface object at index `object`, by
/// its property or by its load state machine.
fn addresses_object(control: &Control, object: u8) -> bool {
    let object = Some(object);

    match control.as_record() {
        Some(LoadControl::LdCtrlLoadImageProp(value)) => value.obj_idx == object,
        Some(LoadControl::LdCtrlCompareProp(value)) => value.obj_idx == object,
        Some(LoadControl::LdCtrlWriteProp(value)) => value.obj_idx == object,
        Some(LoadControl::LdCtrlUnload(value)) => value.lsm_idx == object,
        Some(LoadControl::LdCtrlLoad(value)) => value.lsm_idx == object,
        Some(LoadControl::LdCtrlLoadCompleted(value)) => value.lsm_idx == object,
        _ => false,
    }
}

// --------------------------------------------------------------------------
// Partial `auto` conversion
// --------------------------------------------------------------------------

// Only controls whose scope is `auto` take part. The object a control
// addresses decides: address/association/object tables (types 1, 2, 9)
// belong to group communication, type 4 to the second application, and
// application code (type 3) is not sent again. A control whose object type
// is unknown stays.

enum Decision {
    Keep,
    Remove,
    Replace(Box<LoadControl>),
}

fn convert_auto_controls(
    procedure: &mut Procedure,
    profile: &crate::DeviceProfile,
    parameters: bool,
    group: bool,
    has_second: bool,
) {
    let mut segment_write = true;
    let mut index = 0;

    while index < procedure.len() {
        let cursor = crate::procedure::Cursor::at(index);
        let control = procedure.get(cursor).expect("index is in range");

        if let Some(LoadControl::LdCtrlSetControlVariable(variable)) = control.as_record()
            && variable.name == "EnableSegmentWrite"
        {
            segment_write = variable.value;
        }

        if control.applies_to() != AppliesTo::Auto {
            index += 1;

            continue;
        }

        let decision = decide(control, profile, parameters, group, has_second, segment_write);

        match decision {
            Decision::Keep => index += 1,
            Decision::Remove => {
                procedure.remove(cursor);
            }
            Decision::Replace(record) => {
                let original = procedure.get(cursor).and_then(Control::as_record).cloned();
                let mut replacement = Control::record(*record).expect("builder records use schema values");
                replacement.set_applies_to(AppliesTo::Auto);
                replacement.set_transformed_from(original);
                *procedure.get_mut(cursor).expect("index is in range") = replacement;
                index += 1;
            }
        }
    }
}

fn decide(
    control: &Control,
    profile: &crate::DeviceProfile,
    parameters: bool,
    group: bool,
    has_second: bool,
    segment_write: bool,
) -> Decision {
    let object_type = |index: Option<u8>, object_type: Option<u16>| {
        object_type.or_else(|| index.and_then(|index| profile.object_type_from_index(index)))
    };
    let group_table = |object_type: u16| matches!(object_type, 1 | 2 | 9);
    let keep_if = |condition: bool| if condition { Decision::Keep } else { Decision::Remove };

    let Some(record) = control.as_record() else { return Decision::Keep };

    macro_rules! state_machine {
        ($value:expr) => {
            object_type($value.lsm_idx, $value.obj_type)
        };
    }

    match record {
        LoadControl::LdCtrlLoad(value) => match state_machine!(value) {
            Some(t) if group_table(t) => keep_if(group),
            Some(4) => keep_if(has_second && parameters),
            _ => Decision::Keep,
        },
        LoadControl::LdCtrlLoadCompleted(value) => match state_machine!(value) {
            Some(t) if group_table(t) => keep_if(group),
            Some(4) => keep_if(has_second && parameters),
            _ => Decision::Keep,
        },
        LoadControl::LdCtrlUnload(value) => match state_machine!(value) {
            Some(1 | 2) => keep_if(group),
            Some(3 | 4 | 9) => Decision::Remove,
            _ => Decision::Keep,
        },
        LoadControl::LdCtrlAbsSegment(value) => match state_machine!(value) {
            Some(t) if group_table(t) => keep_if(group),
            Some(t @ (3 | 4)) => {
                if t == 4 && !(has_second && parameters) {
                    Decision::Remove
                } else if segment_write && value.mem_type & 3 == 3 {
                    Decision::Replace(Box::new(LoadControl::LdCtrlWriteMem(LdCtrlWriteMem {
                        address: u32::from(value.address),
                        size: u32::from(value.size),
                        verify: true,
                        ..Default::default()
                    })))
                } else {
                    Decision::Remove
                }
            }
            _ => Decision::Keep,
        },
        LoadControl::LdCtrlRelSegment(value) => match state_machine!(value) {
            Some(t) if group_table(t) => keep_if(group),
            Some(4) => keep_if(has_second),
            _ => Decision::Keep,
        },
        LoadControl::LdCtrlTaskSegment(value) => match state_machine!(value) {
            Some(t) if group_table(t) => keep_if(group),
            Some(3 | 4) => Decision::Remove,
            _ => Decision::Keep,
        },
        LoadControl::LdCtrlTaskPtr(_) | LoadControl::LdCtrlTaskCtrl1(_) | LoadControl::LdCtrlTaskCtrl2(_) => {
            Decision::Remove
        }
        LoadControl::LdCtrlWriteProp(value) => match (object_type(value.obj_idx, value.obj_type), value.prop_id) {
            (Some(1 | 2), 23) | (Some(9), 51 | 52) => keep_if(group),
            _ => Decision::Keep,
        },
        _ => Decision::Keep,
    }
}

// --------------------------------------------------------------------------
// Task 16
// --------------------------------------------------------------------------

const HARDWARE_CONFIGURATIONS: [ResourceName; 4] = [
    ResourceName::HardwareConfig1,
    ResourceName::HardwareConfig2,
    ResourceName::HardwareConfig3,
    ResourceName::HardwareConfig4,
];

impl Builder<'_> {
    /// Task 16: the hardware configuration read from the device must agree with
    /// the finished image.
    pub(super) fn verify_additional_resources(&self) -> Result<(), BuildError> {
        if !self.application() {
            return Ok(());
        }

        for (number, (name, device)) in
            HARDWARE_CONFIGURATIONS.iter().zip(&self.input.online.hardware_config).enumerate()
        {
            let (Some(resource), Some(device)) = (self.resource(*name), device) else { continue };
            let Some(location) = resource.image_or_access_location() else { continue };

            let location = self.image_location(location);

            let expected = self.first().hardware_type.as_deref();
            if !hardware_agrees(&self.image, &location, expected, resource.flavour, device) {
                return Err(BuildError::IncompatibleHardware { index: number as u8 + 1 });
            }
        }

        Ok(())
    }
}

/// Compare the reported hardware configuration with the image at `location`. If the
/// image has no segment there, skip the check unless the location is the device
/// object's hardware type. In that case compare every bit of the program's
/// `hardware_type`.
///
/// The comparison runs over the octets both sides have: an image may hold
/// fewer than the device reports, as a parameter covering only the leading
/// octets of a longer property does, and those octets still decide.
fn hardware_agrees(
    image: &Image,
    location: &ResourceLocation,
    hardware_type: Option<&[u8]>,
    flavour: Option<ResourceFlavour>,
    device: &[u8],
) -> bool {
    const DEVICE_OBJECT: u16 = 0;
    const HARDWARE_TYPE: u16 = 78;

    let named;

    let segment = match image.find(location).and_then(|index| image.get(index)) {
        Some(segment) => segment,
        None => {
            let names_hardware_type = location.space() == AddressSpace::SystemProperty
                && location.object() == DEVICE_OBJECT
                && location.property_id() == HARDWARE_TYPE;

            let Some(hardware_type) = hardware_type.filter(|_| names_hardware_type) else { return true };

            named = Segment::unmasked(*location, hardware_type.to_vec());
            &named
        }
    };

    let offset = (location.start() - segment.location().start()) as usize;
    let length = device.len().min(segment.data().len() - offset);
    let device = &device[..length];
    let image = &segment.data()[offset..offset + length];
    let mask = segment.mask().map_or(vec![0xFF; length], |mask| mask[offset..offset + length].to_vec());

    if flavour == Some(ResourceFlavour::HardwareConfigVersion) && length >= 2 {
        // A version is compatible when the major numbers are equal and the
        // device's minor number is at least the image's.
        let major = |bytes: &[u8]| bytes[0] >> 3;
        let minor = |bytes: &[u8]| ((bytes[0] & 7) << 2) | (bytes[1] >> 6);
        let major_mask = mask[0] >> 3;
        let minor_mask = ((mask[0] & 7) << 2) | (mask[1] >> 6);
        (major(device) & major_mask) == (major(image) & major_mask)
            && (minor(device) & minor_mask) >= (minor(image) & minor_mask)
    } else {
        device.iter().zip(image).zip(&mask).all(|((device, image), mask)| device & mask == image & mask)
    }
}

impl Builder<'_> {
    /// Join adjacent segments and add the restart a task asked for.
    pub(super) fn finalize(&mut self) {
        self.image.combine_adjacent();

        let confirmed = self.profile().supports_confirmed_restart();

        if !self.require_restart {
            return;
        }

        let Some(procedure) = self.procedure.as_mut() else { return };

        let restarts = procedure.controls().iter().any(|control| {
            control.is_restart()
                || matches!(control.as_record(), Some(LoadControl::LdCtrlMasterReset(reset)) if reset.erase_code == 1)
        });
        if restarts {
            return;
        }

        let mut cursor = procedure.find_last(Control::is_disconnect).unwrap_or_else(|| procedure.end());

        let restart = if confirmed { master_reset() } else { LoadControl::LdCtrlRestart(Default::default()) };

        procedure.insert(&mut cursor, control(restart));
    }
}

#[cfg(test)]
mod hardware_tests {
    use super::*;
    use crate::Segment;

    const HARDWARE_TYPE: u16 = 78;

    fn image(data: &[u8], mask: Option<&[u8]>) -> (Image, ResourceLocation) {
        let location = ResourceLocation::system_property(0, HARDWARE_TYPE, 0);
        let mut image = Image::new();
        let segment = Segment::new(location, data.to_vec(), mask.map(<[u8]>::to_vec)).expect("the mask is as long");
        image.add(segment).expect("one segment cannot overlap");
        (image, location)
    }

    #[test]
    fn an_image_shorter_than_the_reported_value_is_still_compared() {
        // A four-octet parameter on the six-octet hardware type.
        let (image, location) = image(b"FTR\x0D", None);

        assert!(hardware_agrees(&image, &location, None, None, b"FTR\x0D\0\0"));
        assert!(!hardware_agrees(&image, &location, None, None, b"FTR\x0C\0\0"));
    }

    #[test]
    fn a_program_naming_its_hardware_type_asks_it_of_a_device_whose_image_holds_none() {
        let location = ResourceLocation::system_property(0, HARDWARE_TYPE, 0);
        let named: &[u8] = &[0x00, 0x06, 0x00, 0x00, 0x00, 0x04];

        assert!(hardware_agrees(&Image::new(), &location, Some(named), None, named));
        assert!(!hardware_agrees(&Image::new(), &location, Some(named), None, &[0x00, 0x06, 0x00, 0x00, 0x00, 0x05]));

        // An image that fills the hardware type decides alone.
        let (image, location) = image(b"FTR\x0D", None);

        assert!(hardware_agrees(&image, &location, Some(named), None, b"FTR\x0D\0\0"));

        // The program's hardware type is the device object's, and stands in
        // for no other hardware configuration.
        let other = ResourceLocation::system_property(0, 79, 0);
        assert!(hardware_agrees(&Image::new(), &other, Some(named), None, &[0xFF; 6]));
    }

    #[test]
    fn only_masked_bits_and_present_segments_are_compared() {
        let (masked, location) = image(&[0x12, 0x34], Some(&[0xFF, 0x00]));

        assert!(hardware_agrees(&masked, &location, None, None, &[0x12, 0x99]));
        assert!(!hardware_agrees(&masked, &location, None, None, &[0x13, 0x34]));
        assert!(hardware_agrees(&Image::new(), &location, None, None, &[0x13, 0x34]));
    }

    #[test]
    fn a_version_accepts_an_equal_major_and_a_minor_not_below_the_image() {
        // Major 2, minor 5: `00010 00101 ......`.
        let version = |major: u8, minor: u8| [(major << 3) | (minor >> 2), (minor & 3) << 6];
        let (image, location) = image(&version(2, 5), None);

        let flavour = Some(ResourceFlavour::HardwareConfigVersion);

        assert!(hardware_agrees(&image, &location, None, flavour, &version(2, 5)));
        assert!(hardware_agrees(&image, &location, None, flavour, &version(2, 6)));
        assert!(!hardware_agrees(&image, &location, None, flavour, &version(2, 4)));
        assert!(!hardware_agrees(&image, &location, None, flavour, &version(3, 5)));
    }
}
