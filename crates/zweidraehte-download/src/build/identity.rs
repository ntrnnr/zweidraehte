//! Tasks 1, 7 and 8: the program's mask, application IDs and PEI type.

use zweidraehte_ets_files::schema::LoadControl;

use super::{BuildError, Builder};
use crate::location::{AddressSpace, ResourceLocation};
use crate::procedure::Cursor;
use crate::profile::{DeviceProfile, ManagementModel, ManagementStyle, ResourceName};
use crate::provider::Application;

impl Builder<'_> {
    /// Task 1: the program runs on the device's mask when the mask ID starts
    /// with the program's, or when a linkable program's mask is one the device
    /// mask declares downward compatible.
    pub(super) fn verify_compatible_mask(&self) -> Result<(), BuildError> {
        if !self.application() {
            return Ok(());
        }

        for application in self.applications() {
            runs_on(self.profile(), application)?;
        }

        Ok(())
    }
}

/// Whether `application` runs on the profile's mask.
pub(crate) fn runs_on(profile: &DeviceProfile, application: &Application) -> Result<(), BuildError> {
    let device = profile.mask_id();
    let program = application.mask_version.as_str();

    let compatible =
        device.starts_with(program) || (application.options.linkable() && profile.is_downward_compatible_to(program));
    if !compatible {
        return Err(BuildError::IncompatibleMask { program: program.to_owned(), device: device.to_owned() });
    }

    Ok(())
}

/// The two program slots: the first application, then the second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    First,
    Second,
}

impl Slot {
    /// Whether a task segment at `machine` announces this slot's program.
    fn owns(self, machine: Option<u8>, bcu2: bool) -> bool {
        match (self, machine) {
            (Slot::First, Some(1..=3)) => true,
            (Slot::First, Some(machine)) => bcu2 && machine <= 3,
            (Slot::Second, Some(4)) => true,
            _ => false,
        }
    }
}

impl Builder<'_> {
    /// Task 7: write each program's identifier into the image, into inline
    /// property writes of it and into its task segments.
    pub(super) fn patch_application_ids(&mut self) -> Result<(), BuildError> {
        if !self.application() {
            return Ok(());
        }

        let bcu2 = self.profile().management_model() == ManagementModel::Bcu2;
        let lsm_style = self.style == ManagementStyle::LoadStateMachine;
        let full = self.full();

        for (slot, name) in [(Slot::First, ResourceName::ApplicationId), (Slot::Second, ResourceName::PeiprogId)] {
            let Some(resource) = self.resource(name) else { continue };

            let application = match slot {
                Slot::First => Some(self.first()),
                Slot::Second => self.second(),
            };

            // The identifier in the resource's width: five bytes, or four that
            // drop the manufacturer's high byte.
            let identifier = application.and_then(|application| {
                let id = application.identity.application_id;

                match resource.length {
                    5 => Some(id.to_vec()),
                    4 => Some(id[1..].to_vec()),
                    _ => None,
                }
            });

            // Products with the legacy option announce the device's current
            // manufacturer (or 0002) in the task segment. With load state
            // machines the task segment and the image share one buffer.
            let mut task_identifier = identifier.clone();

            if let (Some(application), Some(task)) = (application, &mut task_identifier)
                && application.options.legacy_patch_manufacturer_id_in_task_segment().value
                && task.len() == 5
            {
                let current = self.input.online.application_id.as_deref().filter(|id| id.len() == 5);
                let manufacturer = current.map_or([0x00, 0x02], |id| [id[0], id[1]]);
                task[..2].copy_from_slice(&manufacturer);
            }

            let image_identifier = if lsm_style { task_identifier.clone() } else { identifier.clone() };

            let location = resource.image_or_access_location();

            if let (Some(location), Some(identifier)) = (location, &image_identifier) {
                let location = self.image_location(location);

                if let Some(index) = self.image.find(&location) {
                    let segment = self.image.get_mut(index).expect("found segments exist");
                    let offset = location.start().wrapping_sub(segment.location().start()) as usize;
                    let already_valid = segment
                        .mask()
                        .and_then(|mask| mask.get(offset..offset + identifier.len()))
                        .is_some_and(|mask| mask.iter().any(|byte| *byte != 0));

                    if full || already_valid {
                        segment.set_bytes(location.start(), identifier)?;
                    }
                }
            }

            let Some(procedure) = self.procedure.as_mut() else { continue };

            // Inline property writes of the identifier carry it as data.
            if let Some(access_location) = resource.location {
                let mut index = 0;

                while index < procedure.len() {
                    let cursor = Cursor::at(index);
                    let control = procedure.get_mut(cursor).expect("index is in range");
                    let matches = matches!(control.as_record(), Some(LoadControl::LdCtrlWriteProp(write))
                        if write.inline_data.is_some() && writes_location(write, &access_location));

                    if matches {
                        match &image_identifier {
                            Some(identifier) => {
                                // The identifier replaces the start of the
                                // inline data, which keeps its length.
                                if let Some(LoadControl::LdCtrlWriteProp(write)) = control.as_record_mut() {
                                    let mut data =
                                        write.inline_data.as_deref().and_then(super::expand::hex).unwrap_or_default();

                                    if data.len() < identifier.len() {
                                        data.resize(identifier.len(), 0);
                                    }

                                    data[..identifier.len()].copy_from_slice(identifier);
                                    write.inline_data = Some(upper_hex(&data));
                                }
                            }
                            None => {
                                procedure.remove(cursor);

                                continue;
                            }
                        }
                    }

                    index += 1;
                }
            }

            // Task segments announce the identifier; simple management announces
            // a placeholder while the image holds the real one.
            let announced = if lsm_style { task_identifier.clone() } else { Some(vec![0xFF, 0xFF, 0x00, 0x00, 0xFF]) };

            let remove_absent = application.is_none() && location.is_some();
            let mut index = 0;

            while index < procedure.len() {
                let cursor = Cursor::at(index);
                let control = procedure.get_mut(cursor).expect("index is in range");
                let owned = matches!(control.as_record(), Some(LoadControl::LdCtrlTaskSegment(task)) if slot.owns(task.lsm_idx, bcu2));

                if owned {
                    if application.is_some() {
                        if let Some(task) = control.task_identity_mut() {
                            task.application_id = announced.clone();
                        }
                    } else if remove_absent {
                        procedure.remove(cursor);

                        continue;
                    }
                }

                index += 1;
            }
        }

        Ok(())
    }
}

/// Whether `write` writes element 1 of the property at `location`. The
/// occurrence is not compared.
fn writes_location(write: &zweidraehte_ets_files::schema::LdCtrlWriteProp, location: &ResourceLocation) -> bool {
    if write.prop_id != location.property_id() || write.start_element.unwrap_or(1) != 1 || write.count.unwrap_or(1) != 1
    {
        return false;
    }

    match location.space() {
        AddressSpace::SystemProperty => write.obj_idx.map(u16::from) == Some(location.object()),
        AddressSpace::Property => write.obj_idx.is_none() && write.obj_type == Some(location.object()),
        _ => false,
    }
}

pub(super) fn upper_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

impl Builder<'_> {
    /// Task 8: the PEI type in the image and in the task segments.
    pub(super) fn patch_pei_type(&mut self) -> Result<(), BuildError> {
        if !self.application() {
            return Ok(());
        }

        let profile = self.profile();
        let access = self.input.access;
        let resource = profile.resource(ResourceName::ApplicationPeiType, access, Some(self.style)).or_else(|| {
            (self.style == ManagementStyle::LoadStateMachine)
                .then(|| profile.resource(ResourceName::ApplicationPeiType, access, Some(ManagementStyle::Simple)))
                .flatten()
        });
        let location = resource.and_then(|resource| resource.image_or_access_location()).or_else(|| {
            (profile.management_model() == ManagementModel::BimM112)
                .then(|| ResourceLocation::system_property(3, 16, 0))
        });

        if self.full()
            && let Some(location) = location
        {
            let location = self.image_location(location);
            let pei_type = self.first().identity.pei_type;

            if let Some(index) = self.image.find(&location) {
                self.image.get_mut(index).expect("found segments exist").set_byte(location.start(), pei_type)?;
            }
        }

        let lsm_style = self.style == ManagementStyle::LoadStateMachine;
        let bcu2 = profile.management_model() == ManagementModel::Bcu2;

        let peis = [
            (Slot::First, Some(self.first().identity.pei_type)),
            (Slot::Second, self.second().map(|second| second.identity.pei_type)),
        ];

        let Some(procedure) = self.procedure.as_mut() else { return Ok(()) };

        for control in procedure.controls_mut() {
            let Some(LoadControl::LdCtrlTaskSegment(task)) = control.as_record() else { continue };

            let machine = task.lsm_idx;

            for (slot, pei) in peis {
                if let Some(pei) = pei
                    && slot.owns(machine, bcu2)
                    && let Some(identity) = control.task_identity_mut()
                {
                    identity.pei_type = if lsm_style { pei } else { 1 };
                }
            }
        }

        Ok(())
    }
}
