//! Task 2: the basic load procedure.
//!
//! The application's load-procedure style decides where the procedure comes
//! from: the mask's default procedure, the product's own, or the mask's with
//! product fragments spliced in at its merge markers. Legacy product
//! options prepend control-variable and error-mapping records first, and
//! connection normalization runs last.

use zweidraehte_ets_files::product::LoadProcedureStyle;
use zweidraehte_ets_files::schema::{
    CouplerCapability, LdCtrlLoad, LdCtrlLoadCompleted, LdCtrlMasterReset, LdCtrlSetControlVariable, LdCtrlUnload,
    LoadControl,
};

use super::expand::{expand, hex};
use super::{BuildError, Builder, control};
use crate::access::AccessErrorKind;
use crate::procedure::{Control, InternalAction, Procedure, ToleranceScope, select_mask_procedure};
use crate::profile::{ProcedureKind, ResourceName};
use crate::provider::Application;
use crate::{AppliesTo, DownloadOptions};

impl Builder<'_> {
    pub(super) fn basic_load_procedure(&mut self) -> Result<(), BuildError> {
        if self.ip_configuration_only() {
            return Ok(());
        }

        let first = self.first();

        let mut procedure = Procedure::new();

        // Legacy option injections, prepended in this order.
        let options = &first.options;

        if options.legacy_no_optimistic_write().value {
            procedure.append(control(LoadControl::LdCtrlSetControlVariable(LdCtrlSetControlVariable {
                name: "EnableOptimisticWrite".into(),
                value: false,
                ..Default::default()
            })));
        }

        if options.legacy_no_memory_verify_mode().value {
            procedure.append(control(LoadControl::LdCtrlSetControlVariable(LdCtrlSetControlVariable {
                name: "EnableMemoryAutoVerify".into(),
                value: false,
                ..Default::default()
            })));
        }

        if options.legacy_do_not_report_property_write_errors().value {
            procedure.append(Control::internal(InternalAction::Tolerate {
                failure: AccessErrorKind::WriteProtected,
                scope: ToleranceScope::UnverifiedIndexedPropertyWrites,
                tolerated: true,
            }));
        }

        let has_second = self.second().is_some();
        let mask_procedure =
            || select_mask_procedure(self.profile(), ProcedureKind::Load, self.options, has_second, self.input.access);

        match first.load_style {
            LoadProcedureStyle::Default => {
                let Some(selected) = mask_procedure()? else {
                    self.procedure = None;

                    return Ok(());
                };

                procedure
                    .append_all(selected.into_controls().into_iter().filter(|c| c.applies_to().includes(self.options)));

                // A device on a line address, or a segment coupler, keeps its
                // filter table.
                let address = u16::from_be_bytes(self.device().individual_address.0);

                if address & 0xFF != 0
                    && self.device().topology.segment_coupler.is_none()
                    && let Some(clear) = procedure
                        .find_first(|c| matches!(c.as_record(), Some(LoadControl::LdCtrlClearLCFilterTable(_))))
                {
                    procedure.remove(clear);
                }
            }
            LoadProcedureStyle::Product => {
                let own = self.product_procedure(first, false)?;

                match self.second() {
                    Some(second) => {
                        let second_controls = self.product_procedure(second, true)?;

                        if second_controls.is_empty() {
                            procedure.append_all(own);
                        } else {
                            procedure.append_all(second_controls);
                            splice_first_application(&mut procedure, own);
                        }
                    }
                    None => procedure.append_all(own),
                }
            }
            LoadProcedureStyle::Merged => {
                let Some(selected) = mask_procedure()? else {
                    self.procedure = None;

                    return Ok(());
                };

                for mask_control in selected.into_controls() {
                    let Some(LoadControl::LdCtrlMerge(merge)) = mask_control.as_record() else {
                        if mask_control.applies_to().includes(self.options) {
                            procedure.append(mask_control);
                        }

                        continue;
                    };

                    for (application, second) in self.applications().iter().zip([false, true]) {
                        for fragment in application.fragments.iter().filter(|fragment| {
                            fragment.module_instance.is_none() && fragment.merge_id == Some(merge.merge_id)
                        }) {
                            for mut control in self.wrap_product_procedure(application, second, &fragment.controls)? {
                                if control.applies_to() == AppliesTo::Auto {
                                    control.set_applies_to(AppliesTo::All);
                                }

                                if control.applies_to().includes(self.options) {
                                    procedure.append(control);
                                }
                            }
                        }
                    }
                }

                complete_router_objects(&mut procedure, &first.coupler_capabilities);
            }
        }

        procedure.correct_anomalies()?;
        self.procedure = Some(procedure);

        Ok(())
    }
}

/// The interface object type of a router object.
const ROUTER_OBJECT: u16 = 6;

/// Add missing load-state controls for a coupler with two router objects.
///
/// Older product procedures may unload, load or complete only one router object.
/// Inspect each of the three operations independently and add the missing operation
/// for the other object. For a security proxy, process the first object before the
/// second. For a segment coupler without proxy support, insert the second object's
/// missing control before the first object's control.
fn complete_router_objects(procedure: &mut Procedure, capabilities: &[CouplerCapability]) {
    let proxy = capabilities.contains(&CouplerCapability::SecurityProxy);
    if !proxy && !capabilities.contains(&CouplerCapability::SegmentCoupler) {
        return;
    }

    // The three steps differ only in their record type, so each is told
    // apart and built by a pair of functions over the object's occurrence.
    type Step = (fn(&LoadControl) -> Option<u16>, fn(u16) -> LoadControl);

    let steps: [Step; 3] = [
        (
            |record| match record {
                LoadControl::LdCtrlUnload(unload) if unload.obj_type == Some(ROUTER_OBJECT) => {
                    Some(unload.occurrence.unwrap_or(0))
                }
                _ => None,
            },
            |occurrence| {
                LoadControl::LdCtrlUnload(LdCtrlUnload {
                    obj_type: Some(ROUTER_OBJECT),
                    occurrence: Some(occurrence),
                    ..Default::default()
                })
            },
        ),
        (
            |record| match record {
                LoadControl::LdCtrlLoad(load) if load.obj_type == Some(ROUTER_OBJECT) => {
                    Some(load.occurrence.unwrap_or(0))
                }
                _ => None,
            },
            |occurrence| {
                LoadControl::LdCtrlLoad(LdCtrlLoad {
                    obj_type: Some(ROUTER_OBJECT),
                    occurrence: Some(occurrence),
                    ..Default::default()
                })
            },
        ),
        (
            |record| match record {
                LoadControl::LdCtrlLoadCompleted(completed) if completed.obj_type == Some(ROUTER_OBJECT) => {
                    Some(completed.occurrence.unwrap_or(0))
                }
                _ => None,
            },
            |occurrence| {
                LoadControl::LdCtrlLoadCompleted(LdCtrlLoadCompleted {
                    obj_type: Some(ROUTER_OBJECT),
                    occurrence: Some(occurrence),
                    ..Default::default()
                })
            },
        ),
    ];

    for (occurrence_of, build) in steps {
        let of = |control: &Control| control.as_record().and_then(occurrence_of);

        let Some(mut cursor) = procedure.find_first(|control| of(control).is_some()) else { continue };

        let known = procedure.get(cursor).expect("the cursor was just found");
        let applies_to = known.applies_to();

        let other = 1u16.wrapping_sub(of(known).expect("the cursor names a router object"));
        if procedure.controls().iter().any(|control| of(control) == Some(other)) {
            continue;
        }

        if !proxy && other == 0 {
            continue;
        }

        if proxy && other > 0 {
            cursor.advance();
        }

        let mut added = control(build(other));
        added.set_applies_to(applies_to);
        procedure.insert(&mut cursor, added);
    }
}

impl Builder<'_> {
    /// The unload procedure for `self.options`.
    ///
    /// A mask that confirms restarts is unloaded by one master reset: a factory
    /// reset when the network configuration goes too, else a reset that keeps
    /// the address. Any other mask runs its Unload procedure, ranked as for a
    /// device holding a second application, with each merge marker replaced by
    /// the first application's fragment for it.
    // TODO: the resource fallbacks of the unload task, once a product
    // exercises them.
    pub(super) fn unload_procedure(&self) -> Result<Option<Procedure>, BuildError> {
        let network = self.options.intersects(DownloadOptions::NETWORK_CONFIGURATION);

        if self.profile().supports_confirmed_restart() {
            let mut procedure = Procedure::new();
            procedure.append(control(LoadControl::LdCtrlMasterReset(LdCtrlMasterReset {
                erase_code: if network { FACTORY_RESET } else { RESET_TO_DEFAULT },
                channel_number: 0,
                ..Default::default()
            })));

            return Ok(Some(procedure));
        }

        let Some(selected) =
            select_mask_procedure(self.profile(), ProcedureKind::Unload, self.options, true, self.input.access)?
        else {
            return Ok(None);
        };

        let mut procedure = Procedure::new();

        for mask_control in selected.into_controls() {
            let Some(LoadControl::LdCtrlMerge(merge)) = mask_control.as_record() else {
                if mask_control.applies_to().includes(self.options) {
                    procedure.append(mask_control);
                }

                continue;
            };
            let Some(first) = self.applications().first() else { continue };

            for fragment in first
                .fragments
                .iter()
                .filter(|fragment| fragment.module_instance.is_none() && fragment.merge_id == Some(merge.merge_id))
            {
                for mut control in self.wrap_product_procedure(first, false, &fragment.controls)? {
                    if control.applies_to() == AppliesTo::Auto {
                        control.set_applies_to(AppliesTo::All);
                    }

                    if control.applies_to().includes(self.options) {
                        procedure.append(control);
                    }
                }
            }
        }

        Ok(Some(procedure))
    }
}

/// Master reset erase codes: a factory reset clears the individual address
/// too; a reset to default keeps it; one resets the address alone.
pub(crate) const FACTORY_RESET: u8 = 2;
pub(crate) const RESET_INDIVIDUAL_ADDRESS: u8 = 3;
pub(crate) const RESET_TO_DEFAULT: u8 = 7;

impl Builder<'_> {
    /// An application's complete procedure, expanded, corrected and filtered.
    fn product_procedure(&self, application: &Application, second: bool) -> Result<Vec<Control>, BuildError> {
        let Some(fragment) = application.fragments.iter().find(|fragment| fragment.merge_id.is_none()) else {
            return Ok(Vec::new());
        };

        Ok(self
            .wrap_product_procedure(application, second, &fragment.controls)?
            .into_iter()
            .filter(|control| control.applies_to().includes(self.options))
            .collect())
    }
}

/// Insert the first application's controls into the second's procedure: its
/// `Unload`s after the last `Unload` (else after the first `Connect`, else at
/// the beginning), everything else at the end.
fn splice_first_application(procedure: &mut Procedure, controls: Vec<Control>) {
    let mut cursor = match procedure.find_last(|c| matches!(c.as_record(), Some(LoadControl::LdCtrlUnload(_)))) {
        Some(mut cursor) => {
            cursor.advance();
            cursor
        }
        None => match procedure.find_first(Control::is_connect) {
            Some(mut cursor) => {
                cursor.advance();
                cursor
            }
            None => procedure.begin(),
        },
    };

    for control in controls {
        if matches!(control.as_record(), Some(LoadControl::LdCtrlUnload(_))) {
            procedure.insert(&mut cursor, control);
        } else {
            procedure.append(control);
        }
    }
}

impl Builder<'_> {
    /// Expand product content, apply the legacy corrections and wrap it.
    fn wrap_product_procedure(
        &self,
        application: &Application,
        second: bool,
        controls: &[LoadControl],
    ) -> Result<Vec<Control>, BuildError> {
        let mut expanded = expand(controls, application, &self.device().selectors)?;
        self.correct_legacy_controls(application, second, &mut expanded);
        expanded.into_iter().map(|record| Control::record(record).map_err(BuildError::from)).collect()
    }

    /// Corrections for older product procedures.
    fn correct_legacy_controls(&self, application: &Application, second: bool, controls: &mut Vec<LoadControl>) {
        // An application-ID comparison on the application or group-object
        // object, written with the mask `00 00 FF FF 00`, means PID 13. Where
        // the family's application object has another index than the 3 such
        // a program names, it means that object.
        let application_object = self.profile().legacy_application_object();

        for record in controls.iter_mut() {
            if let LoadControl::LdCtrlCompareProp(compare) = record
                && let Some(index @ (3 | 4)) = compare.obj_idx
                && compare.mask.as_deref().and_then(hex).as_deref() == Some(&[0x00, 0x00, 0xFF, 0xFF, 0x00][..])
            {
                if compare.prop_id == 12 {
                    compare.prop_id = 13;
                }

                if index == 3
                    && let Some(object) = application_object
                {
                    compare.obj_idx = Some(object);
                }
            }
        }

        // Masks without a group object table load control ignore the address
        // announcement legacy programs made at state machine 5.
        if self.resource(ResourceName::GroupObjectTableLoadControl).is_none() {
            controls.retain(|record| {
                !matches!(record,
                    LoadControl::LdCtrlLoad(load) if load.lsm_idx == Some(5))
                    && !matches!(record, LoadControl::LdCtrlTaskSegment(task) if task.lsm_idx == Some(5))
            });
        }

        // Where a second application has a load state machine of its own, each
        // program's procedure keeps the machines of its program: the first
        // all but that one, the second that one and those behind it. Without
        // a second application the first keeps its `Unload` of the machine.
        if let Some(second_machine) = self.profile().second_program_machine()
            && !self.input.device.quirks_of(application).has(crate::Quirk::KeepControlsOfEveryLoadStateMachine)
        {
            let has_second = self.second().is_some();
            controls.retain(|record| {
                let Some(machine) = state_machine(record) else { return true };

                if second {
                    machine >= second_machine
                } else {
                    machine != second_machine || (!has_second && matches!(record, LoadControl::LdCtrlUnload(_)))
                }
            });
        }
    }
}

/// The load state machine an indexed load-state control addresses.
fn state_machine(record: &LoadControl) -> Option<u8> {
    match record {
        LoadControl::LdCtrlLoad(value) => value.lsm_idx,
        LoadControl::LdCtrlUnload(value) => value.lsm_idx,
        LoadControl::LdCtrlLoadCompleted(value) => value.lsm_idx,
        LoadControl::LdCtrlAbsSegment(value) => value.lsm_idx,
        LoadControl::LdCtrlTaskSegment(value) => value.lsm_idx,
        LoadControl::LdCtrlTaskPtr(value) => value.lsm_idx,
        LoadControl::LdCtrlTaskCtrl1(value) => value.lsm_idx,
        LoadControl::LdCtrlTaskCtrl2(value) => value.lsm_idx,
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use zweidraehte_ets_files::schema::{LdCtrlWriteProp, LoadControl};

    use super::*;

    /// Router object controls by letter and occurrence: `U`nload, `L`oad,
    /// load `C`ompleted, and `W` for a property write in between.
    fn procedure(shape: &[&str]) -> Procedure {
        Procedure::from_controls(
            shape
                .iter()
                .map(|step| {
                    let occurrence = step[1..].parse().ok();
                    let obj_type = Some(ROUTER_OBJECT);
                    control(match &step[..1] {
                        "U" => LoadControl::LdCtrlUnload(LdCtrlUnload { obj_type, occurrence, ..Default::default() }),
                        "L" => LoadControl::LdCtrlLoad(LdCtrlLoad { obj_type, occurrence, ..Default::default() }),
                        "C" => LoadControl::LdCtrlLoadCompleted(LdCtrlLoadCompleted {
                            obj_type,
                            occurrence,
                            ..Default::default()
                        }),
                        "W" => LoadControl::LdCtrlWriteProp(LdCtrlWriteProp::default()),
                        other => panic!("no control for {other}"),
                    })
                })
                .collect(),
        )
    }

    fn shape(procedure: &Procedure) -> Vec<String> {
        procedure
            .controls()
            .iter()
            .map(|control| match control.as_record() {
                Some(LoadControl::LdCtrlUnload(unload)) => format!("U{}", unload.occurrence.unwrap_or(0)),
                Some(LoadControl::LdCtrlLoad(load)) => format!("L{}", load.occurrence.unwrap_or(0)),
                Some(LoadControl::LdCtrlLoadCompleted(completed)) => format!("C{}", completed.occurrence.unwrap_or(0)),
                _ => "W".to_owned(),
            })
            .collect()
    }

    fn completed(shape_in: &[&str], capabilities: &[CouplerCapability]) -> Vec<String> {
        let mut procedure = procedure(shape_in);
        complete_router_objects(&mut procedure, capabilities);
        shape(&procedure)
    }

    #[test]
    fn a_coupler_without_a_second_router_object_keeps_its_procedure() {
        assert_eq!(completed(&["U0", "L0", "W", "C0"], &[]), ["U0", "L0", "W", "C0"]);
        assert_eq!(completed(&["U0", "L0", "W", "C0"], &[CouplerCapability::RfReady]), ["U0", "L0", "W", "C0"]);
    }

    #[test]
    fn a_segment_coupler_gets_its_second_router_object_before_the_first() {
        let segment = [CouplerCapability::SegmentCoupler];

        assert_eq!(completed(&["U0", "L0", "W", "C0"], &segment), ["U1", "U0", "L1", "L0", "W", "C1", "C0"]);

        // A procedure that knows only the second object is left alone,
        // and so is one that knows both.
        assert_eq!(completed(&["U1", "L1", "W", "C1"], &segment), ["U1", "L1", "W", "C1"]);
        assert_eq!(completed(&["U0", "U1", "L0", "L1", "C0", "C1"], &segment), ["U0", "U1", "L0", "L1", "C0", "C1"]);
    }

    #[test]
    fn a_security_proxy_gets_both_router_objects_in_order() {
        let proxy = [CouplerCapability::SecurityProxy, CouplerCapability::SegmentCoupler];

        assert_eq!(completed(&["U0", "L0", "W", "C0"], &proxy), ["U0", "U1", "L0", "L1", "W", "C0", "C1"]);
        assert_eq!(completed(&["U1", "L1", "W", "C1"], &proxy), ["U0", "U1", "L0", "L1", "W", "C0", "C1"]);
    }

    #[test]
    fn each_step_is_completed_on_its_own() {
        // No unload of a router object: none is added, the loads still are.
        let proxy = [CouplerCapability::SecurityProxy];
        assert_eq!(completed(&["L0", "W", "C0", "C1"], &proxy), ["L0", "L1", "W", "C0", "C1"]);
    }
}
