//! The settings of a device, from the names the project has for them to the
//! references ETS has: the way back of what the import does.

use std::collections::BTreeMap;

use zweidraehte_ets_files::Device;
use zweidraehte_ets_files::installation::{EtsModule, EtsObject, EtsParameter, EtsRound};
use zweidraehte_ets_files::runtime::configuration::ProductDptReferences;
use zweidraehte_ets_files::runtime::model::ExpandedModule;
use zweidraehte_ets_files::schema::{ModuleArg, ParameterTypeDef};
use zweidraehte_project::{InactiveObject, ObjectPriority, ParamValue, ParameterAssignment};

use crate::project::assignment;

/// `id` without the program ahead of it.
fn local<'i>(device: &Device, id: &'i str) -> &'i str {
    let program = &device.program().id;

    id.strip_prefix(program.as_str()).and_then(|rest| rest.strip_prefix('_')).unwrap_or(id)
}

// ================================================================================
// Module instances
// ================================================================================

/// Every module instance of a device, by its name in the project.
pub(super) struct Modules(BTreeMap<String, Module>);

struct Module {
    ets: EtsModule,
    /// What the project has between the name of the instance and the rest of a
    /// reference. ETS leaves it out.
    definition: String,
}

impl Modules {
    /// `places` is what
    /// [`module_places`](zweidraehte_ets_files::installation::module_places)
    /// says of the program.
    pub fn new(device: &Device, places: &BTreeMap<String, Vec<u32>>) -> Self {
        let modules = device.all_expanded_modules().map(|module| {
            let outer = module.outer.as_deref().and_then(|outer| device.get_expanded_module(outer));
            let definition = outer.unwrap_or(module).module_def_id.clone();

            (module.instance_id.clone(), Module { ets: instance(device, module, places), definition })
        });

        Self(modules.collect())
    }

    /// What ETS calls `id` within the application program. `None` where it is in a module instance that the
    /// device does not have.
    pub fn reference(&self, device: &Device, id: &str) -> Option<String> {
        let Some((instance, id)) = id.split_once("::") else { return Some(local(device, id).to_owned()) };
        let module = self.0.get(instance)?;
        let rest = id.strip_prefix(&module.definition)?.strip_prefix('_')?;

        Some(format!("{}_{rest}", module.ets.id))
    }

    /// All of them, an outer module ahead of the ones in it.
    pub fn into_ets(self) -> Vec<EtsModule> {
        let mut modules: Vec<_> = self.0.into_values().map(|module| module.ets).collect();
        modules.sort_by_key(|module| module.order.iter().map(|entry| (entry.element, entry.round)).collect::<Vec<_>>());

        modules
    }
}

fn instance(device: &Device, module: &ExpandedModule, places: &BTreeMap<String, Vec<u32>>) -> EtsModule {
    let mut result = match module.outer.as_deref().and_then(|outer| device.get_expanded_module(outer)) {
        Some(outer) => {
            let mut result = instance(device, outer, places);
            let inner = module.prototype_id.strip_prefix(&outer.module_def_id).unwrap_or(&module.prototype_id);
            result.id.push_str(inner);
            result.module.push_str(inner);
            result
        }
        None => {
            let mut result = EtsModule::default();
            result.id = local(device, &module.prototype_id).to_owned();
            result.module.clone_from(&result.id);
            result
        }
    };

    // Where nothing repeats a module, its instance still has a number.
    let rounds: Vec<_> = module.rounds.iter().map(u32::to_string).collect();
    result.id.push_str("_MI-");
    result.id.push_str(if rounds.is_empty() { "1".to_owned() } else { rounds.join("-") }.as_str());

    let elements = places.get(&module.prototype_id).into_iter().flatten();
    let rounds = module.rounds.iter().copied().chain([1]);
    result.order.extend(elements.zip(rounds).map(|(element, round)| EtsRound { element: *element, round }));

    result.arguments = module.module.args.iter().filter_map(|given| argument(device, module, given)).collect();

    result
}

/// The name and the value of an argument. In a module inside another one, ETS
/// has the part that the inner one adds, and leaves the outer one out of the
/// name.
fn argument(device: &Device, module: &ExpandedModule, given: &ModuleArg) -> Option<(String, String)> {
    let outer = module.outer.as_deref().and_then(|outer| device.get_expanded_module(outer));
    let name = |id: &str| {
        let inner = outer.and_then(|outer| id.strip_prefix(&outer.module_def_id)?.strip_prefix('_'));
        inner.unwrap_or(local(device, id)).to_owned()
    };

    match given {
        ModuleArg::TextArg { ref_id, value, .. } => Some((name(ref_id), value.clone())),
        ModuleArg::NumericArg { ref_id, value, base_value, .. } => {
            let base = outer.zip(base_value.as_ref()).and_then(|(outer, base)| {
                outer.module.args.iter().find_map(|argument| match argument {
                    ModuleArg::NumericArg { ref_id, value, .. } if ref_id == base => *value,
                    _ => None,
                })
            });
            Some((name(ref_id), ((*value)? - base.unwrap_or(0)).to_string()))
        }
    }
}

// ================================================================================
// Parameters and communication objects
// ================================================================================

/// The values that ETS stores and the project does not have, because it works
/// them out again. Nothing says that ETS does so when it opens a file.
pub(super) fn implied(device: &Device) -> Vec<ParameterAssignment> {
    let values = device.values_to_store().into_iter();

    // Raw bytes have no spelling in a project file.
    values.filter_map(|(id, value)| assignment(id.to_owned(), value.clone()).ok()).collect()
}

/// `None` where the parameter is in a module instance that the device does not
/// have.
pub(super) fn parameter(device: &Device, modules: &Modules, source: &ParameterAssignment) -> Option<EtsParameter> {
    let value = match &source.value {
        ParamValue::Integer(value) => value.to_string(),
        ParamValue::Float(value) => value.to_string(),
        ParamValue::Text(value) => {
            let info = device.get_configuration_parameter_info(&source.id);
            let kind = info.and_then(|info| device.get_parameter_type(&info.type_id)).map(|kind| &kind.type_def);

            // The file has a color without the sign that the product has.
            match kind {
                Some(ParameterTypeDef::TypeColor(_)) => value.trim_start_matches('#').to_owned(),
                _ => value.clone(),
            }
        }
    };

    // ETS reads the reference of a parameter with its application program only,
    // and the one of an object without. It takes no other form of either: one
    // that it cannot read costs the project the whole line.
    let reference = format!("{}_{}", device.program().id, modules.reference(device, &source.id)?);

    Some(EtsParameter { reference, value })
}

/// The reference of every object that is shown, by the number it has. Where
/// several have one number, the first one stands for them.
pub(super) fn object_references(device: &Device, modules: &Modules) -> BTreeMap<u16, String> {
    let mut references = BTreeMap::new();

    for (id, number) in device.visible_object_ids() {
        if let Some(reference) = modules.reference(device, &id) {
            references.entry(number).or_insert(reference);
        }
    }

    references
}

/// The reference of the object with `number`, which is not shown. Where several
/// have one number, the first one stands for them.
pub(super) fn hidden_reference(device: &Device, modules: &Modules, number: u16) -> Option<String> {
    let (id, _) = device.all_object_ids().into_iter().find(|(_, it)| *it == number)?;

    modules.reference(device, &id)
}

/// `links` has the identifiers of the group addresses, the sending one first.
pub(super) fn object(reference: String, source: &InactiveObject, links: Vec<String>) -> EtsObject {
    let mut object = EtsObject::default();
    let (texts, flags) = (&source.texts, &source.flags);

    object.reference = reference;
    object.links = links;
    object.text.clone_from(&texts.name);
    object.function_text.clone_from(&texts.function);
    object.description.clone_from(&texts.description);
    object.data_type = texts.dpt.as_deref().and_then(data_type);
    object.read = flags.read;
    object.write = flags.write;
    object.communication = flags.communication;
    object.transmit = flags.transmit;
    object.update = flags.update;
    object.read_on_init = flags.read_on_init;
    object.priority = flags.priority.map(|priority| {
        match priority {
            ObjectPriority::System => "System",
            ObjectPriority::High => "High",
            ObjectPriority::Alarm => "Alert",
            ObjectPriority::Low => "Low",
        }
        .to_owned()
    });

    object
}

/// `1.001` as `DPST-1-1`, and `1` as `DPT-1`.
pub(super) fn data_type(dpt: &str) -> Option<String> {
    if !dpt.contains('.') {
        return Some(format!("DPT-{dpt}"));
    }
    let dpt = ProductDptReferences::parse(dpt)?.preferred();

    Some(match dpt.subtype {
        Some(subtype) => format!("DPST-{}-{subtype}", dpt.main),
        None => format!("DPT-{}", dpt.main),
    })
}
