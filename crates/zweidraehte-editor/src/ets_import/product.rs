//! The settings of a device, from the references the file has to the ones the
//! project has.
//!
//! Both name a parameter or an object by its identifier in the product. For
//! one of a module, the file names the instance by a number of its own and
//! says elsewhere which module and which repetitions made it. The project has
//! the module and the repetitions in the name.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use zweidraehte_ets_files::Device;
use zweidraehte_ets_files::installation::{EtsDevice, EtsModule, EtsObject, EtsParameter};
use zweidraehte_ets_files::product::SelectedProduct;
use zweidraehte_ets_files::runtime::configuration::{ConfigurationError, ProductConfiguration, effective_default};
use zweidraehte_ets_files::runtime::model::{ExpandedModule, ParameterValue};
use zweidraehte_ets_files::runtime::{apply_configuration, configuration_from_device};
use zweidraehte_project::{ObjectFlagOverrides, ObjectPriority, ParamValue, ParameterAssignment, ProjectDeviceId};

use super::report::{ImportNote, ParameterProblem};
use crate::project::NO_SPAN;

/// What the project says of a device's product.
#[derive(Debug, Default)]
pub(super) struct Settings {
    pub parameters: Vec<ParameterAssignment>,
    pub objects: BTreeMap<u16, ObjectSettings>,
    /// Objects that are not shown, by their references in the file.
    pub hidden_objects: Vec<(String, Vec<String>)>,
}

#[derive(Debug, Default)]
pub(super) struct ObjectSettings {
    /// The identifiers of its group addresses in the file, the sending one
    /// first.
    pub links: Vec<String>,
    pub flags: ObjectFlagOverrides,
}

/// The settings that `source` has for a device of `product`.
pub(super) fn settings(
    product: &Arc<SelectedProduct>,
    id: &ProjectDeviceId,
    source: &EtsDevice,
    notes: &mut Vec<ImportNote>,
) -> Settings {
    let mut device = Device::from_product(Arc::clone(product), None, None);
    let written = set_parameters(&mut device, id, source, notes);

    let parameters = parameters(product, &device, id, &written, notes);
    let (objects, hidden_objects) = objects(&device, source);

    Settings { parameters, objects, hidden_objects }
}

// ================================================================================
// Parameters
// ================================================================================

/// Give `device` the values in `source`. Returns the ones it took, by their
/// identifiers in the project.
fn set_parameters(
    device: &mut Device,
    id: &ProjectDeviceId,
    source: &EtsDevice,
    notes: &mut Vec<ImportNote>,
) -> BTreeMap<String, String> {
    let mut written = BTreeMap::new();
    let mut set = |device: &mut Device, found: Vec<(String, &EtsParameter)>| {
        let mut values = Vec::new();
        for (target, parameter) in found {
            match read(device, &target, parameter) {
                Ok(value) => {
                    values.extend(value.map(|value| (target.clone(), value)));
                    written.insert(target, parameter.value.clone());
                }
                Err(reason) => notes.push(ImportNote::ParameterSkipped {
                    device: id.clone(),
                    parameter: parameter.reference.clone(),
                    value: parameter.value.clone(),
                    reason,
                }),
            }
        }
        device.set_parameter_values(values);
    };

    // The parameters of the program decide which instances a module has, and
    // those of a module can do so for the modules in it. So each round sets
    // what it finds, until one finds nothing more.
    let program = device.program().id.clone();
    let (mut waiting, root): (Vec<_>, Vec<_>) = source
        .parameters
        .iter()
        .partition(|parameter| module_of(source, local(&program, &parameter.reference)).is_some());
    let root =
        root.into_iter().map(|parameter| (format!("{program}_{}", local(&program, &parameter.reference)), parameter));
    set(device, root.collect());

    loop {
        let instances = Instances::new(device, &source.modules);
        let mut found = Vec::new();
        waiting.retain(|parameter| match instances.find(source, local(&program, &parameter.reference)) {
            Some(target) => {
                found.push((target, *parameter));
                false
            }
            None => true,
        });
        if found.is_empty() {
            break;
        }
        set(device, found);
    }
    // The instances of the others are switched off.
    written.extend(waiting.into_iter().map(|parameter| (parameter.reference.clone(), parameter.value.clone())));

    written
}

/// The value to set for `target`, or `None` where the product does not let it
/// be set.
fn read(device: &Device, target: &str, parameter: &EtsParameter) -> Result<Option<ParameterValue>, ParameterProblem> {
    if device.get_configuration_parameter_info(target).is_none() {
        return Err(ParameterProblem::Unknown);
    }
    let value = device.read_parameter_value(target, &parameter.value).ok_or(ParameterProblem::NoValue)?;

    match device.check_parameter_value(target, &value) {
        Ok(()) => Ok(Some(value)),
        // What a product calculates cannot be edited, but is kept.
        Err(ConfigurationError::NotConfigurable(_)) => Ok(device.is_calculation_parameter(target).then_some(value)),
        Err(error) => Err(ParameterProblem::Refused(error.to_string())),
    }
}

/// What the project has to say of the values in `device`: those that are shown
/// and are not the default.
fn parameters(
    product: &Arc<SelectedProduct>,
    device: &Device,
    id: &ProjectDeviceId,
    written: &BTreeMap<String, String>,
    notes: &mut Vec<ImportNote>,
) -> Vec<ParameterAssignment> {
    let mut configuration = configuration_from_device(device);
    let mut skip = |parameter: String, reason| {
        let value = written.get(&parameter).cloned().unwrap_or_default();
        notes.push(ImportNote::ParameterSkipped { device: id.clone(), parameter, value, reason });
    };

    configuration.parameters.retain(|parameter| {
        let is_storable = !matches!(parameter.value, ParameterValue::Bytes(_));
        if !is_storable {
            skip(parameter.id.clone(), ParameterProblem::RawBytes);
        }

        is_storable
    });

    // What is left has to give the same device again, or it could not be
    // opened. Leave out what stands in the way of that.
    while let Err(error) =
        apply_configuration(&mut Device::from_product(Arc::clone(product), None, None), &ProductConfiguration {
            parameters: configuration.parameters.clone(),
            objects: Vec::new(),
        })
    {
        let culprit = match &error {
            ConfigurationError::UnknownParameter(parameter)
            | ConfigurationError::NotConfigurable(parameter)
            | ConfigurationError::NotVisible(parameter)
            | ConfigurationError::InvalidValue { param: parameter, .. }
            | ConfigurationError::Rejected { param: parameter, .. } => Some(parameter),
            _ => None,
        };
        let position = culprit.and_then(|id| configuration.parameters.iter().position(|kept| kept.id == *id));
        let reason = ParameterProblem::Refused(error.to_string());

        match position {
            Some(position) => skip(configuration.parameters.remove(position).id, reason),
            None => {
                for parameter in configuration.parameters.drain(..) {
                    skip(parameter.id, reason.clone());
                }
                break;
            }
        }
    }

    let kept: BTreeSet<_> = configuration.parameters.iter().map(|parameter| parameter.id.as_str()).collect();
    let hidden = written
        .iter()
        .filter(|(parameter, raw)| {
            !kept.contains(parameter.as_str())
                && !is_shown(device, parameter)
                // A default that is hidden comes back as it was.
                && !(effective_default(device, parameter).is_some()
                    && effective_default(device, parameter) == device.read_parameter_value(parameter, raw))
        })
        .count();
    if hidden > 0 {
        notes.push(ImportNote::HiddenParameters { device: id.clone(), count: hidden });
    }

    let assign = |id: String, value: ParameterValue| {
        let value = match value {
            ParameterValue::Integer(value) => ParamValue::Integer(value),
            ParameterValue::Float(value) => ParamValue::Float(value),
            ParameterValue::Text(value) => ParamValue::Text(value),
            ParameterValue::Bytes(_) => unreachable!("raw bytes were taken out above"),
        };

        ParameterAssignment { id, value, span: NO_SPAN }
    };

    configuration.parameters.into_iter().map(|parameter| assign(parameter.id, parameter.value)).collect()
}

fn is_shown(device: &Device, parameter: &str) -> bool {
    match parameter.split_once("::") {
        Some((instance, reference)) => device.is_module_param_ref_visible(instance, reference),
        None => device.is_param_ref_visible(parameter),
    }
}

// ================================================================================
// Communication objects
// ================================================================================

type HiddenObjects = Vec<(String, Vec<String>)>;

fn objects(device: &Device, source: &EtsDevice) -> (BTreeMap<u16, ObjectSettings>, HiddenObjects) {
    let instances = Instances::new(device, &source.modules);

    // The number of every object that is shown, by its name in the project.
    let mut numbers = BTreeMap::new();
    for reference in device.visible_com_object_refs() {
        if let Some(object) = device.get_com_object(&reference.ref_id) {
            numbers.insert(reference.id.clone(), object.number);
        }
    }
    for object in device.visible_module_com_objects() {
        numbers.insert(format!("{}::{}", object.module.instance_id, object.reference.id), object.number);
    }

    let mut objects: BTreeMap<u16, ObjectSettings> = BTreeMap::new();
    let mut hidden = Vec::new();
    for object in &source.objects {
        let flags = flags(object);
        if object.links.is_empty() && flags == ObjectFlagOverrides::default() {
            continue;
        }

        let reference = local(&device.program().id, &object.reference);
        let name = match module_of(source, reference) {
            Some(_) => instances.find(source, reference),
            None => Some(format!("{}_{reference}", device.program().id)),
        };

        match name.and_then(|name| numbers.get(&name)) {
            Some(number) => {
                let settings = objects.entry(*number).or_default();
                settings.links.extend(object.links.iter().cloned());
                settings.flags = flags;
            }
            None => hidden.push((object.reference.clone(), object.links.clone())),
        }
    }

    (objects, hidden)
}

fn flags(object: &EtsObject) -> ObjectFlagOverrides {
    ObjectFlagOverrides {
        communication: object.communication,
        read: object.read,
        write: object.write,
        transmit: object.transmit,
        update: object.update,
        read_on_init: object.read_on_init,
        priority: object.priority.as_deref().and_then(|priority| match priority {
            "System" => Some(ObjectPriority::System),
            "High" => Some(ObjectPriority::High),
            "Alert" => Some(ObjectPriority::Alarm),
            "Low" => Some(ObjectPriority::Low),
            _ => None,
        }),
    }
}

// ================================================================================
// Module instances
// ================================================================================

/// A reference without the program, or the module, ahead of it: `P-1_R-2` of
/// `M-00FA_A-1_P-1_R-2`. Many files leave the program out themselves.
fn local<'r>(program: &str, reference: &'r str) -> &'r str {
    reference.strip_prefix(program).and_then(|rest| rest.strip_prefix('_')).unwrap_or(reference)
}

/// The module instance that `reference` is in, and what follows it. An
/// instance in another one has the longer name.
fn module_of<'s>(source: &'s EtsDevice, reference: &'s str) -> Option<(&'s str, &'s str)> {
    source
        .modules
        .iter()
        .filter_map(|module| Some((module.id.as_str(), reference.strip_prefix(module.id.as_str())?.strip_prefix('_')?)))
        .max_by_key(|(module, _)| module.len())
}

/// Which instance in the project is which one in the file.
struct Instances<'d>(BTreeMap<&'d str, Instance<'d>>);

#[derive(Clone)]
struct Instance<'d> {
    /// Its name in the project.
    name: &'d str,
    /// What comes before the rest of a reference of the file in the name that
    /// the product has for the same thing. For a module inside another one,
    /// the file repeats the name of its definition, but not of the outer one.
    definition: &'d str,
}

impl<'d> Instances<'d> {
    fn new(device: &'d Device, modules: &'d [EtsModule]) -> Self {
        let known: BTreeMap<_, _> = device
            .all_expanded_modules()
            .map(|module| {
                let outer = module.outer.as_deref().and_then(|outer| device.get_expanded_module(outer));
                let definition = &outer.unwrap_or(module).module_def_id;

                (position(device, module), Instance { name: &module.instance_id, definition })
            })
            .collect();
        let find = |module: &'d EtsModule| {
            Some((module.id.as_str(), known.get(&(module.module.clone(), module.rounds.clone()))?.clone()))
        };

        Self(modules.iter().filter_map(find).collect())
    }

    /// The name in the project of what the file calls `reference`.
    fn find(&self, source: &EtsDevice, reference: &str) -> Option<String> {
        let (module, rest) = module_of(source, reference)?;
        let instance = self.0.get(module)?;

        Some(format!("{}::{}_{rest}", instance.name, instance.definition))
    }
}

/// Where `module` is, as [`EtsModule`] has it: the authored modules down to it
/// and the rounds that made it.
fn position(device: &Device, module: &ExpandedModule) -> (String, Vec<u32>) {
    let from_the_inside_out = module.rounds.iter().rev().copied();

    let Some(outer) = module.outer.as_deref().and_then(|outer| device.get_expanded_module(outer)) else {
        return (local(&device.program().id, &module.prototype_id).to_owned(), from_the_inside_out.collect());
    };

    let (mut path, mut rounds) = position(device, outer);
    path.push('_');
    path.push_str(local(&outer.module_def_id, &module.prototype_id));
    rounds.push(1);
    rounds.extend(from_the_inside_out);

    (path, rounds)
}
