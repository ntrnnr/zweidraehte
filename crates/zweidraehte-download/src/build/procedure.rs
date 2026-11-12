//! Task 2: the basic load procedure.
//!
//! The application's load-procedure style decides where the procedure comes
//! from: the mask's default procedure, the product's own, or the mask's with
//! product fragments spliced in at its merge markers. Legacy product
//! options prepend control-variable and error-mapping records first, and
//! connection normalization runs last.

use zweidraehte_ets_files::product::LoadProcedureStyle;
use zweidraehte_ets_files::schema::{LdCtrlMasterReset, LdCtrlSetControlVariable, LoadControl};

use super::expand::{expand, hex};
use super::{BuildError, Context, control};
use crate::access::AccessErrorKind;
use crate::procedure::{Control, InternalAction, Procedure, ToleranceScope, select_mask_procedure};
use crate::profile::{ManagementModel, ProcedureKind, ResourceName};
use crate::provider::Application;
use crate::{AppliesTo, DownloadOptions};

/// Products whose System 7 controls are kept whatever load state machine
/// they address. Each entry is an application ID prefix.
const UNFILTERED_SYSTEM7_PRODUCTS: &[&str] = &[
    "M-0001_A-8018-04",
    "M-0001_A-8018-06",
    "M-0001_A-8018-08",
    "M-0001_A-8020-01",
    "M-0001_A-8020-02",
    "M-0001_A-8020-03",
    "M-0001_A-8023-11",
];

pub(super) fn basic_load_procedure(context: &mut Context<'_>) -> Result<(), BuildError> {
    if context.ip_configuration_only() {
        return Ok(());
    }

    let first = context.first();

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

    let has_second = context.second().is_some();
    let mask_procedure = || {
        select_mask_procedure(context.profile(), ProcedureKind::Load, context.options, has_second, context.input.access)
    };

    match first.load_style {
        LoadProcedureStyle::Default => {
            let Some(selected) = mask_procedure()? else {
                context.procedure = None;

                return Ok(());
            };

            procedure
                .append_all(selected.into_controls().into_iter().filter(|c| c.applies_to().includes(context.options)));

            // A device on a line address, or a segment coupler, keeps its
            // filter table.
            let address = u16::from_be_bytes(context.device().individual_address.0);

            if address & 0xFF != 0
                && context.device().topology.segment_coupler.is_none()
                && let Some(clear) =
                    procedure.find_first(|c| matches!(c.as_record(), Some(LoadControl::LdCtrlClearLCFilterTable(_))))
            {
                procedure.remove(clear);
            }
        }
        LoadProcedureStyle::Product => {
            let own = product_procedure(context, first, false)?;

            match context.second() {
                Some(second) => {
                    let second_controls = product_procedure(context, second, true)?;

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
                context.procedure = None;

                return Ok(());
            };

            for mask_control in selected.into_controls() {
                let Some(LoadControl::LdCtrlMerge(merge)) = mask_control.as_record() else {
                    if mask_control.applies_to().includes(context.options) {
                        procedure.append(mask_control);
                    }

                    continue;
                };

                for (application, second) in context.applications().iter().zip([false, true]) {
                    for fragment in application.fragments.iter().filter(|fragment| {
                        fragment.module_instance.is_none() && fragment.merge_id == Some(merge.merge_id)
                    }) {
                        for mut control in wrap(context, application, second, &fragment.controls)? {
                            if control.applies_to() == AppliesTo::Auto {
                                control.set_applies_to(AppliesTo::All);
                            }

                            if control.applies_to().includes(context.options) {
                                procedure.append(control);
                            }
                        }
                    }
                }
            }
            // TODO: security-proxy and segment-coupler fix-ups of the router
            // object's load controls, once `CouplerCapabilities` is parsed.
        }
    }

    procedure.correct_anomalies()?;
    context.procedure = Some(procedure);

    Ok(())
}

/// The unload procedure for `context.options`.
///
/// A mask that confirms restarts is unloaded by one master reset: a factory
/// reset when the network configuration goes too, else a reset that keeps
/// the address. Any other mask runs its Unload procedure, ranked as for a
/// device holding a second application, with each merge marker replaced by
/// the first application's fragment for it.
// TODO: the access-key unlock (`LOCK_DEVICE`) and resource fallbacks of the
// unload task, once a product exercises them.
pub(super) fn unload_procedure(context: &Context<'_>) -> Result<Option<Procedure>, BuildError> {
    let network = context.options.intersects(DownloadOptions::NETWORK_CONFIGURATION);

    if context.profile().supports_confirmed_restart() {
        let mut procedure = Procedure::new();
        procedure.append(control(LoadControl::LdCtrlMasterReset(LdCtrlMasterReset {
            erase_code: if network { FACTORY_RESET } else { RESET_TO_DEFAULT },
            channel_number: 0,
            ..Default::default()
        })));

        return Ok(Some(procedure));
    }

    let Some(selected) =
        select_mask_procedure(context.profile(), ProcedureKind::Unload, context.options, true, context.input.access)?
    else {
        return Ok(None);
    };

    let mut procedure = Procedure::new();

    for mask_control in selected.into_controls() {
        let Some(LoadControl::LdCtrlMerge(merge)) = mask_control.as_record() else {
            if mask_control.applies_to().includes(context.options) {
                procedure.append(mask_control);
            }

            continue;
        };
        let Some(first) = context.applications().first() else { continue };

        for fragment in first
            .fragments
            .iter()
            .filter(|fragment| fragment.module_instance.is_none() && fragment.merge_id == Some(merge.merge_id))
        {
            for mut control in wrap(context, first, false, &fragment.controls)? {
                if control.applies_to() == AppliesTo::Auto {
                    control.set_applies_to(AppliesTo::All);
                }

                if control.applies_to().includes(context.options) {
                    procedure.append(control);
                }
            }
        }
    }

    Ok(Some(procedure))
}

/// Master reset erase codes: a factory reset clears the individual address
/// too; a reset to default keeps it; one resets the address alone.
pub(crate) const FACTORY_RESET: u8 = 2;
pub(crate) const RESET_INDIVIDUAL_ADDRESS: u8 = 3;
pub(crate) const RESET_TO_DEFAULT: u8 = 7;

/// An application's complete procedure, expanded, corrected and filtered.
fn product_procedure(
    context: &Context<'_>,
    application: &Application,
    second: bool,
) -> Result<Vec<Control>, BuildError> {
    let Some(fragment) = application.fragments.iter().find(|fragment| fragment.merge_id.is_none()) else {
        return Ok(Vec::new());
    };

    Ok(wrap(context, application, second, &fragment.controls)?
        .into_iter()
        .filter(|control| control.applies_to().includes(context.options))
        .collect())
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

/// Expand product content, apply the legacy corrections and wrap it.
fn wrap(
    context: &Context<'_>,
    application: &Application,
    second: bool,
    controls: &[LoadControl],
) -> Result<Vec<Control>, BuildError> {
    let mut expanded = expand(controls, application, &context.device().selectors)?;
    correct_legacy_controls(context, application, second, &mut expanded);
    expanded.into_iter().map(|record| Control::record(record).map_err(BuildError::from)).collect()
}

/// Corrections for older product procedures.
fn correct_legacy_controls(
    context: &Context<'_>,
    application: &Application,
    second: bool,
    controls: &mut Vec<LoadControl>,
) {
    let mask = context.mask();

    // An application-ID comparison on the application or group-object
    // object, written with the mask `00 00 FF FF 00`, means PID 13; System B
    // programs that named object 3 meant object 4.
    for record in controls.iter_mut() {
        if let LoadControl::LdCtrlCompareProp(compare) = record
            && let Some(index @ (3 | 4)) = compare.obj_idx
            && compare.mask.as_deref().and_then(hex).as_deref() == Some(&[0x00, 0x00, 0xFF, 0xFF, 0x00][..])
        {
            if compare.prop_id == 12 {
                compare.prop_id = 13;
            }

            if index == 3 && mask & 0x0FF0 == 0x07B0 {
                compare.obj_idx = Some(4);
            }
        }
    }

    // Masks without a group object table load control ignore the address
    // announcement legacy programs made at state machine 5.
    if context.resource(ResourceName::GroupObjectTableLoadControl).is_none() {
        controls.retain(|record| {
            !matches!(record,
                LoadControl::LdCtrlLoad(load) if load.lsm_idx == Some(5))
                && !matches!(record, LoadControl::LdCtrlTaskSegment(task) if task.lsm_idx == Some(5))
        });
    }

    // System 7: the first application owns state machines 1 to 3, the second
    // state machine 4. Without a second application the first keeps its
    // `Unload` of state machine 4.
    if context.profile().management_model() == ManagementModel::BimM112
        && !UNFILTERED_SYSTEM7_PRODUCTS.iter().any(|prefix| application.id.starts_with(prefix))
    {
        let has_second = context.second().is_some();
        controls.retain(|record| {
            let Some(machine) = system7_state_machine(record) else { return true };

            if second {
                machine >= 4
            } else {
                machine != 4 || (!has_second && matches!(record, LoadControl::LdCtrlUnload(_)))
            }
        });
    }
}

/// The load state machine an indexed load-state control addresses.
fn system7_state_machine(record: &LoadControl) -> Option<u8> {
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
