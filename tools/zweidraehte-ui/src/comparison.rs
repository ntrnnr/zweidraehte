//! What a comparison of a device with the project found, in the list of
//! operations: the differences of one device, and which of several differ.

use std::collections::BTreeMap;

use eframe::egui::{CursorIcon, Label, RichText, ScrollArea, Sense, Ui};
use zweidraehte_download::{Comparison, Difference, IpSetting};
use zweidraehte_editor::worker::{DeviceTask, OperationRequest};
use zweidraehte_editor::{DifferingParameter, Operation, OperationId, ProductEditor, Session};
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_ets_files::runtime::presentation::FormPresentation;
use zweidraehte_project::ProjectDeviceId;
use zweidraehte_proto::address::GroupAddress;

use crate::language::texts;
use crate::operations::label_of_device;
use crate::parameters::value_text;
use crate::theme::{Palette, strong};

/// More lines than this are only counted.
const MOST: usize = 100;
const HEIGHT: f32 = 220.0;

/// Puts a list into a sentence.
type ListText = fn(&str) -> String;

/// One difference: what it is about, and the two sides where there are two.
#[derive(Debug, Clone, PartialEq)]
struct Line {
    subject: String,
    sides: Option<[String; 2]>,
    /// Whether the project can take over the value of the device.
    is_parameter: bool,
}

/// The lines of the comparisons that were in sight. It takes going through the
/// whole product to find the names of parameters.
#[derive(Default)]
pub struct Comparisons {
    lines: BTreeMap<OperationId, Vec<Line>>,
}

impl Comparisons {
    /// What `operation` found to differ. Names of parameters need the product of
    /// the device, and until it is there the lines are made anew each time.
    fn lines(&mut self, session: &Session, operation: &Operation, comparison: &Comparison) -> &[Line] {
        let product = operation.request().device().and_then(|id| session.editor().device(id));
        let id = operation.id();

        if product.is_none() || !self.lines.contains_key(&id) {
            self.lines.insert(id, lines_of(session, operation, comparison, product));
        }

        &self.lines[&id]
    }

    /// Whether a visible parameter differs, as far as that is known.
    pub fn has_parameters(&self, id: OperationId) -> bool {
        self.lines.get(&id).is_some_and(|lines| lines.iter().any(|line| line.is_parameter))
    }

    /// Forget the operations that are no longer in the list.
    pub fn retain(&mut self, session: &Session) {
        self.lines.retain(|id, _| session.operation(*id).is_some());
    }

    /// Have the names made anew, in another language.
    pub fn clear(&mut self) {
        self.lines.clear();
    }

    /// What `operation` found.
    pub fn show(&mut self, ui: &mut Ui, session: &Session, operation: &Operation, comparison: &Comparison) {
        let palette = Palette::from_ui(ui);
        if comparison.is_equal() {
            ui.add(Label::new(texts().matches_project).wrap());
        } else {
            ui.add(Label::new(RichText::new(texts().differs_from_project).color(palette.warning)).wrap());

            let lines = self.lines(session, operation, comparison);
            ScrollArea::vertical().id_salt("differences").max_height(HEIGHT).show(ui, |ui| {
                for line in lines.iter().take(MOST) {
                    ui.add(Label::new(&line.subject).wrap());
                    if let Some([project, device]) = &line.sides {
                        let sides = format!("{}: {project}\n{}: {device}", texts().in_project, texts().device);
                        ui.indent("sides", |ui| {
                            ui.add(Label::new(RichText::new(sides).small().color(palette.text_weak)).wrap());
                        });
                    }
                }

                if lines.len() > MOST {
                    ui.weak((texts().more_differences)(lines.len() - MOST));
                }
            });
        }

        match comparison.program_memory.as_deref() {
            None => {}
            Some([]) => _ = ui.add(Label::new(texts().program_memory_matches).wrap()),
            Some(differing) => {
                let note = (texts().program_memory_differs)(differing.len());
                ui.add(Label::new(RichText::new(note).color(palette.text_weak)).wrap());
            }
        }

        // Nothing was asked for where the program is another one.
        if comparison.application_program_loaded == Some(true) {
            for (part, note) in [
                (comparison.parameters_loaded, texts().parameters_not_compared),
                (comparison.communication_part_loaded, texts().communication_not_compared),
            ] {
                if part.is_none() {
                    ui.add(Label::new(RichText::new(note).color(palette.text_weak)).wrap());
                }
            }
        }
    }
}

fn lines_of(
    session: &Session,
    operation: &Operation,
    comparison: &Comparison,
    product: Option<&ProductEditor>,
) -> Vec<Line> {
    let plain = |subject: &str| Line { subject: subject.to_owned(), sides: None, is_parameter: false };
    let with_sides = |subject: String, project: String, device: String| Line {
        subject,
        sides: Some([project, device]),
        is_parameter: false,
    };

    // An object goes by its number, and by its name where that is known.
    let object = |number: u16| {
        let rows = product.map(|product| &product.view().com_object_rows[..]).unwrap_or_default();
        let name = rows.iter().find(|row| row.number == number).map(|row| format!("{} {}", row.name, row.function));

        format!("{} {number} {}", texts().object, name.unwrap_or_default()).trim_end().to_owned()
    };
    let addresses = |addresses: &[GroupAddress]| match addresses {
        [] => texts().no_addresses.to_owned(),
        addresses => addresses.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
    };

    let mut lines = Vec::new();
    for difference in &comparison.differences {
        // These have a line for each way to differ.
        let lists: &[(ListText, String)] = match difference {
            Difference::GroupKeys { missing, other, surplus } => &[
                (texts().missing_keys, listed(missing)),
                (texts().other_keys, listed(other)),
                (texts().surplus_keys, listed(surplus)),
            ],
            Difference::SecurityPeers { missing, surplus } => {
                &[(texts().missing_senders, listed(missing)), (texts().surplus_senders, listed(surplus))]
            }
            _ => &[],
        };
        if !lists.is_empty() {
            lines.extend(lists.iter().filter(|(_, list)| !list.is_empty()).map(|(text, list)| plain(&text(list))));
            continue;
        }

        lines.push(match difference {
            Difference::DeviceNotFound => plain(texts().device_unreachable),
            Difference::ApplicationNotLoaded { .. } => plain(texts().no_program_loaded),
            Difference::OtherApplication { configured, reported, .. } => {
                with_sides(texts().other_program_loaded.to_owned(), program_text(configured), program_text(reported))
            }
            Difference::ObjectFlags { object: number, configured, device } => {
                with_sides(object(*number), configured.to_string(), device.to_string())
            }
            Difference::ObjectSize { object: number, configured, device } => {
                let size = |bits: &u16| (texts().data_length)(usize::from(*bits));

                with_sides(object(*number), size(configured), size(device))
            }
            Difference::ObjectAddresses { object: number, configured, device } => {
                with_sides(object(*number), addresses(configured), addresses(device))
            }
            Difference::ObjectSecurity { object: number, configured, device } => with_sides(
                object(*number),
                object_security(*configured).to_owned(),
                object_security(*device).to_owned(),
            ),
            Difference::IpSetting { setting, configured, device } => with_sides(
                setting_label(*setting).to_owned(),
                setting_text(*setting, configured),
                setting_text(*setting, device),
            ),
            Difference::FilterTable { differing_bits } => plain(&(texts().differing_filter)(*differing_bits)),
            Difference::Contents(octets) => plain(&(texts().differing_octets)(octets.len())),
            // One that was added there and not here yet.
            difference => plain(&difference.to_string()),
        });
    }

    let differs_in_octets = comparison.differences.iter().any(|found| matches!(found, Difference::Contents(_)));
    if let Some(product) = product.filter(|_| differs_in_octets) {
        let differing = session.differing_parameters(operation.id()).unwrap_or_default();

        // The octets can belong to parameters that are switched off, which would
        // only be confusing to name.
        if differing.shown.is_empty() {
            lines.push(plain(texts().no_visible_parameter));
        }
        lines.extend(differing.shown.iter().map(|parameter| parameter_line(product, parameter)));
    }

    lines
}

fn listed(addresses: &[impl ToString]) -> String {
    addresses.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

/// How an object is secured, by its flags in the table of the device.
pub fn object_security(flags: u8) -> &'static str {
    match flags & 0b11 {
        0 => texts().not_secured,
        1 => texts().authentication,
        _ => texts().authentication_confidentiality,
    }
}

fn setting_label(setting: IpSetting) -> &'static str {
    match setting {
        IpSetting::InstallationId => texts().installation_number,
        IpSetting::RoutingMulticastAddress => texts().multicast_address,
        IpSetting::TimeToLive => texts().multicast_ttl,
        IpSetting::FriendlyName => texts().friendly_name,
        IpSetting::AddressAssignment => texts().address_assignment,
        IpSetting::IpAddress => texts().ip_address,
        IpSetting::SubnetMask => texts().subnet_mask,
        IpSetting::DefaultGateway => texts().gateway,
        IpSetting::AdditionalAddresses => texts().tunnel_addresses,
        IpSetting::LatencyTolerance => texts().latency_tolerance,
        IpSetting::SyncLatency => texts().sync_latency,
        IpSetting::SecureManagement => texts().secure_management,
        IpSetting::SecureTunnelling => texts().secure_tunnelling,
        IpSetting::SecureRouting => texts().secure_routing,
        // One that was added there and not here yet.
        _ => texts().not_known,
    }
}

fn setting_text(setting: IpSetting, octets: &[u8]) -> String {
    match (setting, octets) {
        (setting, [version]) if setting.is_service() => if *version == 0 { texts().off } else { texts().on }.to_owned(),
        (IpSetting::AddressAssignment, [1]) => texts().fixed_address.to_owned(),
        (IpSetting::AddressAssignment, [4]) => texts().dhcp.to_owned(),
        (IpSetting::AdditionalAddresses, []) => texts().no_addresses.to_owned(),
        (setting, octets) => setting.value_text(octets),
    }
}

fn parameter_line(product: &ProductEditor, parameter: &DifferingParameter) -> Line {
    let description = product.view().device.parameter_description(&parameter.reference);
    let widget = description.map(|description| FormPresentation::parameter_widget(&description));
    let shown = |value: &ParameterValue| match &widget {
        Some(widget) => value_text(value, widget),
        None => String::new(),
    };

    let project = parameter.project.as_ref().map(shown).unwrap_or_default();
    let device = parameter.device.as_ref().map_or_else(|_| texts().cannot_be_read.to_owned(), shown);

    Line {
        subject: product.parameter_label(&parameter.reference).replace(['\r', '\n'], " "),
        sides: Some([project, device]),
        is_parameter: true,
    }
}

/// The identifier of an application program, as octets.
fn program_text(identifier: &[u8]) -> String {
    match identifier {
        [] => texts().not_known.to_owned(),
        identifier => identifier.iter().map(|octet| format!("{octet:02X}")).collect(),
    }
}

/// Which of the devices that were compared differ, where there are several.
/// Returns the one that was clicked.
pub fn show_overview(ui: &mut Ui, session: &Session, finished: &[&Operation]) -> Option<ProjectDeviceId> {
    let palette = Palette::from_ui(ui);

    // The last comparison of a device is the one that counts.
    let mut compared: BTreeMap<&ProjectDeviceId, Option<bool>> = BTreeMap::new();
    for operation in finished {
        if let OperationRequest::Task { device, task: DeviceTask::Compare | DeviceTask::CompareAll } =
            operation.request()
        {
            compared.insert(device, operation.comparison().map(|comparison| !comparison.is_equal()));
        }
    }
    if compared.len() < 2 {
        return None;
    }

    let having = |wanted: Option<bool>| compared.iter().filter(move |(_, differs)| **differs == wanted);
    let (differing, failed) = (having(Some(true)).count(), having(None).count());
    ui.add(Label::new(strong((texts().compared_devices)(compared.len() - failed, differing))).wrap());

    let mut chosen = None;
    let mut list = |ui: &mut Ui, wanted| {
        let mut devices: Vec<_> = having(wanted).map(|(id, _)| *id).collect();
        devices.sort_by_key(|id| session.editor().project().devices.get(*id).and_then(|device| device.address));

        for id in devices {
            let label = RichText::new(label_of_device(session.editor().project(), id)).color(palette.accent);
            let response = ui.add(Label::new(label).truncate().sense(Sense::click()));
            if response.on_hover_cursor(CursorIcon::PointingHand).clicked() {
                chosen = Some(id.clone());
            }
        }
    };

    list(ui, Some(true));
    if failed > 0 {
        ui.add(Label::new((texts().uncompared_devices)(failed)).wrap());
        list(ui, None);
    }

    chosen
}
