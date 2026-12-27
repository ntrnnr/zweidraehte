//! Load state machine controls: their nine-byte payloads and the
//! handshake through a control property or the memory load control block.

use zweidraehte_ets_files::schema::LoadControl;
use zweidraehte_proto::messages::apdu::load_control::LoadState;

use super::property::selector;
use super::{ExecutionErrorKind, Failure, Outcome, ProcedureRun};
use crate::access::{AccessErrorKind, DeviceManagement, MemorySpace, ObjectSelector};
use crate::location::AddressSpace;
use crate::procedure::Control;
use crate::profile::ResourceName;

/// PID_LOAD_STATE_CONTROL.
const LOAD_STATE_CONTROL: u16 = 5;
/// The security interface object.
const SECURITY_OBJECT: u16 = 17;
/// The IP parameter object.
const IP_OBJECT: u16 = 11;
/// Temporary states a machine may pass through, and how long they may last.
const LOAD_COMPLETING: u8 = 5;
const UNLOADING: u8 = 4;
const POLL_INTERVAL_MS: u32 = 100;
const POLL_LIMIT_MS: u32 = 30_000;

/// A machine's target, transition and payload.
struct Event {
    index: Option<u8>,
    object_type: Option<u16>,
    occurrence: Option<u16>,
    transition: u8,
    payload: [u8; 9],
}

fn event(control: &Control, record: &LoadControl) -> Outcome<Event> {
    let mut payload = [0u8; 9];

    let (index, object_type, occurrence, transition) = match record {
        LoadControl::LdCtrlUnload(c) => (c.lsm_idx, c.obj_type, c.occurrence, 4),
        LoadControl::LdCtrlLoad(c) => (c.lsm_idx, c.obj_type, c.occurrence, 1),
        LoadControl::LdCtrlLoadCompleted(c) => (c.lsm_idx, c.obj_type, c.occurrence, 2),
        LoadControl::LdCtrlAbsSegment(c) => {
            payload[0] = c.seg_type;
            payload[1..3].copy_from_slice(&c.address.to_be_bytes());
            payload[3..5].copy_from_slice(&c.size.to_be_bytes());
            payload[5] = c.access;
            payload[6] = c.mem_type;
            payload[7] = c.seg_flags;
            (c.lsm_idx, c.obj_type, c.occurrence, 3)
        }
        LoadControl::LdCtrlRelSegment(c) => {
            payload[0] = 0x0B;
            payload[1..5].copy_from_slice(&c.size.to_be_bytes());
            payload[5] = c.mode;
            payload[6] = c.fill;
            (c.lsm_idx, c.obj_type, c.occurrence, 3)
        }
        LoadControl::LdCtrlTaskSegment(c) => {
            let task = control.task_identity().cloned().unwrap_or_default();
            payload[0] = 0x02;
            payload[1..3].copy_from_slice(&c.address.to_be_bytes());
            payload[3] = task.pei_type;

            // An unpatched identity sends zeros.
            if let Some(id) = task.application_id {
                let length = id.len().min(5);
                payload[4..4 + length].copy_from_slice(&id[..length]);
            }

            (c.lsm_idx, c.obj_type, c.occurrence, 3)
        }
        LoadControl::LdCtrlTaskPtr(c) => {
            payload[0] = 0x03;
            payload[1..3].copy_from_slice(&c.init_ptr.to_be_bytes());
            payload[3..5].copy_from_slice(&c.save_ptr.to_be_bytes());
            payload[5..7].copy_from_slice(&c.serial_ptr.to_be_bytes());
            (c.lsm_idx, c.obj_type, c.occurrence, 3)
        }
        LoadControl::LdCtrlTaskCtrl1(c) => {
            payload[0] = 0x04;
            payload[1..3].copy_from_slice(&c.address.to_be_bytes());
            payload[3] = c.count;
            (c.lsm_idx, c.obj_type, c.occurrence, 3)
        }
        LoadControl::LdCtrlTaskCtrl2(c) => {
            payload[0] = 0x05;
            payload[1..3].copy_from_slice(&c.callback.to_be_bytes());
            payload[3..5].copy_from_slice(&c.address.to_be_bytes());
            payload[5..7].copy_from_slice(&c.seg0.to_be_bytes());
            payload[7..9].copy_from_slice(&c.seg1.to_be_bytes());
            (c.lsm_idx, c.obj_type, c.occurrence, 3)
        }
        LoadControl::LdCtrlMaxLength(c) => {
            payload[0] = 0x0A;
            payload[1..3].copy_from_slice(&(c.size as u16).to_be_bytes());
            (c.lsm_idx, c.obj_type, c.occurrence, 3)
        }
        _ => unreachable!("only load state machine controls reach the machine"),
    };

    Ok(Event { index, object_type, occurrence, transition, payload })
}

/// The state a transition must reach: 1 and 3 loading, 2 loaded,
/// 4 unloaded.
pub(super) fn expected(transition: u8) -> u8 {
    match transition {
        1 | 3 => 2,
        2 => 1,
        4 => 0,
        _ => 3,
    }
}

/// The temporary state a transition may pass through first.
fn temporary(transition: u8) -> Option<u8> {
    match transition {
        2 => Some(LOAD_COMPLETING),
        4 => Some(UNLOADING),
        _ => None,
    }
}

/// The name of a load state in an error message.
fn state_name(state: u8) -> String {
    LoadState::try_from(state).map_or_else(|_| format!("{state:02X}h"), |state| format!("\"{state}\""))
}

/// `event` left its machine in state `actual`. The machine and the event say
/// which part of the configuration the device refused, and when.
fn unexpected(event: &Event, actual: u8) -> Failure {
    let expected = expected(event.transition);

    let machine = match (event.index, event.object_type) {
        (Some(index), _) => format!("load state machine {index}"),
        (None, Some(object_type)) => format!("the load state machine of object type {object_type}"),
        (None, None) => "the load state machine".to_owned(),
    };

    let action = match event.transition {
        1 => "starting to load it",
        2 => "completing its load",
        3 => "describing or allocating its memory",
        4 => "unloading it",
        _ => "an event",
    };

    Failure::new(
        ExecutionErrorKind::UnexpectedLoadState { expected, actual },
        format!("{machine} is in state {} after {action}, not {}", state_name(actual), state_name(expected)),
    )
}

impl<D: DeviceManagement> ProcedureRun<'_, '_, D> {
    pub(super) async fn drive_load_state_machine(&mut self, control: &Control, record: &LoadControl) -> Outcome {
        let event = event(control, record)?;

        if self.target.profile.has_memory_mapped_load_controls() {
            self.memory_mapped(&event).await?;
        } else {
            self.property_mapped(&event).await?;
        }

        // A segment the device allocated at a fixed address is written from the
        // image right away when it is EEPROM and the image holds it.
        if let LoadControl::LdCtrlAbsSegment(segment) = record
            && self.variables.segment_write
            && segment.mem_type & 3 == 3
            && self.image.find(&crate::ResourceLocation::standard_memory(u32::from(segment.address))).is_some()
        {
            self.write_image_range(u32::from(segment.address), u32::from(segment.size)).await?;
        }

        // A relative segment allocated with mode 1 is filled by the device;
        // later writes need not send runs of its fill byte. The image may hold
        // the segment by type or by index; both are registered.
        if let LoadControl::LdCtrlRelSegment(segment) = record
            && segment.mode == 1
        {
            let object = selector(segment.lsm_idx, segment.obj_type, segment.occurrence)?;

            if let ObjectSelector::Type { object_type, occurrence } = object {
                let location = crate::ResourceLocation::relative_memory_by_object_type(object_type, occurrence, 0);
                self.register_fill(&location, segment.size, segment.fill);
            }

            let index = self.target.indexed(object).await?;
            self.register_fill(&crate::ResourceLocation::relative_memory(index, 0), segment.size, segment.fill);
        }

        Ok(())
    }

    async fn property_mapped(&mut self, event: &Event) -> Outcome {
        let object = selector(event.index, event.object_type, event.occurrence)?;

        // A type-addressed machine is driven as a function on its type,
        // answering a return code and the new state, where the extended
        // services fit the frame: for the security object whatever the profile
        // declares, for other objects only where it declares them. Other
        // machines, and any machine on a standard frame, take a control write
        // at their (located) index.
        let function = match object {
            ObjectSelector::Type { object_type: SECURITY_OBJECT, .. } => self.target.service_apdu() >= 16,
            ObjectSelector::Type { .. } => {
                self.target.profile.supports_property_extended_services() && self.target.service_apdu() >= 16
            }
            ObjectSelector::Index(_) => false,
        };

        let target = if function { object } else { ObjectSelector::Index(self.target.indexed(object).await?) };

        // Driving a machine moves its relative memory, so the base found for
        // it no longer holds. A machine driven by its type has to be located
        // for that, where any base is known at all; the IP and security
        // objects have no relative memory to forget.
        let forgotten = match target {
            ObjectSelector::Index(index) => Some(index),
            ObjectSelector::Type { object_type, .. }
                if !self.target.session.relative_bases.is_empty()
                    && !matches!(object_type, IP_OBJECT | SECURITY_OBJECT) =>
            {
                Some(self.target.indexed(object).await?)
            }
            ObjectSelector::Type { .. } => None,
        };

        if let Some(index) = forgotten {
            self.target.session.relative_bases.remove(&index);
        }

        let mut data = vec![event.transition];
        data.extend_from_slice(&event.payload);

        let mut state = if function {
            match self.target.device.function_property(target, LOAD_STATE_CONTROL, &data, false).await?[..] {
                [0, state] => state,
                ref reply => {
                    return Err(Failure::new(
                        ExecutionErrorKind::Access(AccessErrorKind::ControlFailed),
                        format!("the load control function answered {reply:02X?}"),
                    ));
                }
            }
        } else {
            self.target.device.control_property(target, LOAD_STATE_CONTROL, &data).await?
        };

        let wanted = expected(event.transition);
        let mut waited = 0;

        while Some(state) == temporary(event.transition) && waited < POLL_LIMIT_MS {
            self.target.device.delay(POLL_INTERVAL_MS).await;
            waited += POLL_INTERVAL_MS;
            state = self
                .target
                .device
                .read_property(target, LOAD_STATE_CONTROL, 1, 1, 1)
                .await?
                .first()
                .copied()
                .unwrap_or(3);
        }

        if state != wanted {
            return Err(unexpected(event, state));
        }

        Ok(())
    }

    async fn memory_mapped(&mut self, event: &Event) -> Outcome {
        let machine = event.index.ok_or_else(|| Failure::invalid("a memory-mapped machine without an index"))?;

        // The mask says where each machine takes its events and shows its
        // state.
        let (control_name, status_name) = match machine {
            1 => (ResourceName::GroupAddressTableLoadControl, ResourceName::GroupAddressTableLoadStatus),
            2 => (ResourceName::GroupAssociationTableLoadControl, ResourceName::GroupAssociationTableLoadStatus),
            3 => (ResourceName::ApplicationLoadControl, ResourceName::ApplicationLoadStatus),
            4 => (ResourceName::PeiprogLoadControl, ResourceName::PeiprogLoadStatus),
            other => return Err(Failure::unsupported(format!("memory-mapped load state machine {other}"))),
        };

        let profile = &self.target.profile;
        let located = |name: ResourceName| {
            profile
                .remote_resource(name)
                .and_then(|resource| resource.location)
                .ok_or_else(|| Failure::invalid(format!("the mask has no {name:?} resource")))
        };

        let control = located(control_name)?;
        let status = located(status_name)?;

        if control.space() != AddressSpace::StandardMemory {
            return Err(Failure::unsupported(format!("a memory-mapped load control in {:?}", control.space())));
        }

        // [(lsm << 4) | transition, payload[0], 00, payload[1..9]], unverified.
        let mut block = vec![(machine << 4) | event.transition, event.payload[0], 0];
        block.extend_from_slice(&event.payload[1..]);
        self.target.device.write_memory(MemorySpace::Standard, control.start(), &block, false, false).await?;

        let wanted = expected(event.transition);
        let mut waited = 0;

        loop {
            self.target.device.delay(POLL_INTERVAL_MS).await;
            waited += POLL_INTERVAL_MS;

            let state = self.target.read_memory(MemorySpace::Standard, status.start(), 1).await?[0];
            if state == wanted {
                return Ok(());
            }

            if Some(state) != temporary(event.transition) || waited >= POLL_LIMIT_MS {
                return Err(unexpected(event, state));
            }
        }
    }
}
