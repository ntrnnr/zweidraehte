//! An open device as the project's source writes it.

use std::collections::{BTreeMap, BTreeSet};

use zweidraehte_ets_files::runtime::configuration::{
    ProductConfiguration, ProductDptReferences, configuration_from_device, effective_com_objects,
};
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_project::{
    AuthoredProject, DraftNet, MembershipRole, Net, NetId, NetSecurityPolicy, ObjectFlagOverrides, ObjectMembership,
    ObjectTexts, ParamValue, ParameterAssignment, ProjectDevice, ProjectDeviceDraft, ProjectDeviceId, ProjectDeviceRf,
    ProjectObjectConfiguration, SourceSpan,
};

use super::ProjectEditor;
use crate::product::{ProductEditor, ProductView};
use crate::{Error, Result};

/// The renderer writes new text for a draft and reads no spans of it.
/// For a draft, which stands nowhere yet.
pub(crate) const NO_SPAN: SourceSpan = SourceSpan { start: 0, end: 0 };

pub(super) fn draft_net(net: &Net) -> DraftNet {
    DraftNet {
        id: net.id.clone(),
        labels: net.labels.clone(),
        address: net.address,
        dpt: net.dpt.clone(),
        central: net.central,
        unfiltered: net.unfiltered,
        security: net.security,
    }
}

/// `device` as the project has it, to be changed and rendered again.
pub(crate) fn draft_device(project: &AuthoredProject, device: &ProjectDevice) -> ProjectDeviceDraft {
    // The domain and KNX/IP values of the segment the device is on: its
    // line's main segment, or the sub-segment below it.
    let segment = project.segment_around(device);

    ProjectDeviceDraft {
        id: device.id.clone(),
        labels: device.labels.clone(),
        location: device.location.clone(),
        active: device.active,
        product: device.product.clone(),
        place: device.place,
        address: device.address,
        medium: device.medium,
        domain: segment.as_ref().and_then(|segment| segment.domain),
        ip_line: segment.as_ref().and_then(|segment| segment.ip),
        ip: device.ip.clone(),
        routing: device.routing,
        serial: device.serial,
        max_apdu: device.max_apdu,
        data_secure: device.data_secure,
        rf: ProjectDeviceRf { ack_slots_span: None, ..device.rf.clone() },
        parameters: device.parameters.clone(),
        inactive_parameters: device.inactive_parameters.clone(),
        objects: device.objects.clone(),
        inactive_objects: device.inactive_objects.clone(),
        details: device.details.clone(),
        nets: project.nets.values().map(|net| (net.id.clone(), draft_net(net))).collect(),
    }
}

impl ProjectEditor {
    /// The draft with the open device `id` as its editor shows it.
    pub(super) fn render_device(&self, id: &ProjectDeviceId) -> Result<String> {
        let existing = self.draft.devices.get(id).ok_or_else(|| Error::UnknownDevice(id.clone()))?;
        let editor = self.devices.get(id).ok_or_else(|| Error::DeviceNotOpen(id.clone()))?;
        let product = editor.view();

        let mut draft = draft_device(&self.draft, existing);
        draft.parameters = parameters(product)?;
        // Not checked: what the product says to these counts when they are
        // shown.
        let hidden = product.hidden_parameters.iter();
        draft.inactive_parameters =
            hidden.map(|(id, value)| assignment(id.clone(), value.clone())).collect::<Result<_>>()?;
        draft.objects = objects(product, &mut draft.nets);
        // The editor does not know the texts, and an object keeps its own while
        // the parameters hide it.
        for object in existing.objects.values().filter(|object| object.texts != ObjectTexts::default()) {
            let kept = draft.objects.entry(object.com_object).or_insert_with(|| no_settings(object.com_object));
            kept.texts = object.texts.clone();
        }
        settle_hidden_objects(&mut draft, editor);
        draft.data_secure = product.data_secure;

        // The editor switches these two. The slots are the project's, and
        // an allocation may have changed them since the device was opened.
        draft.rf.retransmitter = product.rf.retransmitter;
        draft.rf.slow_resender = product.rf.slow_resender;

        Ok(self.draft.render_device_update(&draft)?)
    }
}

/// Put the settings of objects that the parameters hide aside, and those of
/// objects that are shown again back.
///
/// The links of an object stay with it where an edit hides it: the device
/// cannot be loaded then, so nobody loses a link without noticing.
fn settle_hidden_objects(draft: &mut ProjectDeviceDraft, editor: &ProductEditor) {
    let shown = editor.view().device.visible_object_ids();
    let numbers: BTreeSet<_> = shown.iter().map(|(_, number)| *number).collect();

    let is_put_aside = |number: &u16, object: &mut ProjectObjectConfiguration| {
        !numbers.contains(number) && object.memberships.is_empty()
    };
    for (number, object) in draft.objects.extract_if(.., is_put_aside).collect::<Vec<_>>() {
        match editor.object_id(number) {
            Some(id) => drop(draft.inactive_objects.insert(id, object.into())),
            // The product has no such object at all. That is for the user to see.
            None => drop(draft.objects.insert(number, object)),
        }
    }

    for (id, number) in shown {
        if !draft.objects.contains_key(&number)
            && let Some(object) = draft.inactive_objects.remove(&id)
        {
            draft.objects.insert(number, object.shown_as(number));
        }
    }
}

/// The values that differ from their defaults. Each is checked here once
/// more: a source with a value the product refuses would not open again.
fn parameters(product: &ProductView) -> Result<Vec<ParameterAssignment>> {
    configuration_from_device(&product.device)
        .parameters
        .into_iter()
        .map(|parameter| {
            product.device.check_parameter_value(&parameter.id, &parameter.value)?;

            assignment(parameter.id, parameter.value)
        })
        .collect()
}

/// A value as the project writes it, which has no way to write raw bytes.
pub(crate) fn assignment(id: String, value: ParameterValue) -> Result<ParameterAssignment> {
    let value = match value {
        ParameterValue::Integer(value) => ParamValue::Integer(value),
        ParameterValue::Float(value) => ParamValue::Float(value),
        ParameterValue::Text(value) => ParamValue::Text(value),
        ParameterValue::Bytes(_) => return Err(Error::RawBytes(id)),
    };

    Ok(ParameterAssignment { id, value, span: NO_SPAN })
}

pub(super) fn no_settings(number: u16) -> ProjectObjectConfiguration {
    ProjectObjectConfiguration {
        com_object: number,
        texts: ObjectTexts::default(),
        memberships: Vec::new(),
        flags: ObjectFlagOverrides::default(),
        span: NO_SPAN,
    }
}

/// The objects with a link or a flag of their own. An address no net has
/// yet becomes a new one in `nets`.
fn objects(product: &ProductView, nets: &mut BTreeMap<NetId, DraftNet>) -> BTreeMap<u16, ProjectObjectConfiguration> {
    let mut by_address: BTreeMap<_, _> = nets.values().map(|net| (net.address, net.id.clone())).collect();

    // Evaluated here and not taken from the object table, which may be
    // stale.
    let shown: BTreeMap<_, _> = effective_com_objects(&product.device, &ProductConfiguration::default())
        .into_iter()
        .map(|object| (object.number, object))
        .collect();

    let mut objects = BTreeMap::new();

    for (number, bindings) in product.device.all_bindings() {
        let memberships = bindings
            .iter()
            .map(|binding| {
                let address = binding.group_address;
                let net = by_address.entry(address).or_insert_with(|| {
                    let id = NetId::new(format!(
                        "ga_{}_{}_{}",
                        address.main_group(),
                        address.middle_group(),
                        address.sub_group8()
                    ))
                    .expect("`ga_` and digits form an identifier");

                    nets.entry(id.clone()).or_insert_with(|| DraftNet {
                        id: id.clone(),
                        labels: Default::default(),
                        address,
                        dpt: shown.get(&number).and_then(|object| {
                            net_dpt(object.datapoint_type.as_deref().unwrap_or_default(), &object.object_size)
                        }),
                        central: false,
                        unfiltered: false,
                        security: NetSecurityPolicy::Automatic,
                    });

                    id
                });

                ObjectMembership {
                    net: net.clone(),
                    role: if binding.is_sending { MembershipRole::Primary } else { MembershipRole::Additional },
                    span: NO_SPAN,
                }
            })
            .collect();

        objects.insert(number, ProjectObjectConfiguration {
            memberships,
            flags: product.object_flag_overrides.get(&number).copied().unwrap_or_default(),
            ..no_settings(number)
        });
    }

    // An object can have flags of its own without a link.
    for (&number, &flags) in &product.object_flag_overrides {
        objects.entry(number).or_insert(ProjectObjectConfiguration { flags, ..no_settings(number) });
    }

    objects
}

/// The datapoint type of a net first linked to an object: the one the
/// object prefers, or else a common one of its size. A net can do without
/// one, which is better than one that does not fit.
fn net_dpt(references: &str, size: &str) -> Option<String> {
    if let Some(references) = ProductDptReferences::parse(references) {
        return Some(references.preferred().to_string());
    }

    let common = match size {
        "1 Bit" => "1.001",
        "2 Bit" => "2.001",
        "4 Bit" => "3.007",
        "1 Byte" => "5.001",
        "2 Bytes" => "7.001",
        "3 Bytes" => "10.001",
        "4 Bytes" => "12.001",
        "8 Bytes" => "29.001",
        "14 Bytes" => "16.001",
        _ => return None,
    };

    Some(common.to_owned())
}

#[cfg(test)]
mod tests {
    use super::net_dpt;

    #[test]
    fn a_new_net_takes_the_specific_type_the_object_names() {
        assert_eq!(net_dpt("DPT-1 DPST-1-1", "1 Bit").as_deref(), Some("1.001"));
        assert_eq!(net_dpt("DPT-5", "1 Byte").as_deref(), Some("5"), "the product leaves open which it is");
        assert_eq!(net_dpt("", "2 Bytes").as_deref(), Some("7.001"));
        assert_eq!(net_dpt("", "6 Bytes"), None);
    }
}
