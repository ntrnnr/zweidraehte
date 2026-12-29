//! The secured devices of the project, and whether the sequence numbers that are
//! stored for them are those that the devices go on with.
//!
//! What came of it is in the row of each device, so that one that failed among
//! many is found, and still there after the next one was asked.

use std::collections::{BTreeMap, BTreeSet};

use eframe::egui::{Align, Button, Label, Layout, Margin, Panel, RichText, Sense, Ui, WidgetInfo, accesskit};
use egui_extras::{Column as TableColumn, TableBuilder};
use zweidraehte_client::IndividualAddress;
use zweidraehte_editor::monitor::{Inspection, InspectionState, SequenceBehind, SynchronizedSequences};

use super::names::Names;
use crate::icons;
use crate::language::texts;
use crate::theme::Palette;

const ROW_HEIGHT: f32 = 24.0;
/// Address, name, and the two numbers. The result has the rest.
const COLUMN_WIDTHS: [f32; 4] = [90.0, 280.0, 150.0, 200.0];

#[derive(Default)]
pub struct SecurityPanel {
    /// The devices with a key.
    secured: BTreeSet<IndividualAddress>,
    outcomes: BTreeMap<IndividualAddress, Outcome>,
}

/// What a device last said about its sequence numbers.
enum Outcome {
    Synchronized(SynchronizedSequences),
    Behind(SequenceBehind),
    Failed(String),
}

/// What the user wants from the panel.
pub enum Choice {
    /// To enter this device on the page.
    Device(IndividualAddress),
    /// To accept the lower number of the device that is entered.
    Accept(SequenceBehind),
}

impl SecurityPanel {
    /// Take over which devices have a key. With other ones it is another project,
    /// whose devices can have the same addresses.
    pub fn know(&mut self, secured: BTreeSet<IndividualAddress>) {
        if self.secured != secured {
            self.outcomes.clear();
            self.secured = secured;
        }
    }

    pub fn count(&self) -> usize {
        self.secured.len()
    }

    /// Take what became of a request to `device`. Any of them can fail because
    /// the number of the device is too low.
    pub fn take(&mut self, device: IndividualAddress, inspection: &Inspection, is_synchronizing: bool) {
        let outcome = match (&inspection.state, inspection.behind, inspection.sequences) {
            (InspectionState::Failed(_), Some(behind), _) => Outcome::Behind(behind),
            (InspectionState::Failed(reason), None, _) if is_synchronizing => Outcome::Failed(reason.clone()),
            (InspectionState::Done, _, Some(sequences)) => Outcome::Synchronized(sequences),
            _ => return,
        };

        self.outcomes.insert(device, outcome);
    }

    /// Whether `device` takes nothing until its lower number is accepted.
    pub fn is_behind(&self, device: IndividualAddress) -> bool {
        matches!(self.outcomes.get(&device), Some(Outcome::Behind(_)))
    }

    /// Draw the devices. `entered` is the one on the page, and `asked` the one
    /// whose numbers are on their way.
    pub fn show(
        &self,
        ui: &mut Ui,
        names: &Names,
        entered: Option<IndividualAddress>,
        asked: Option<IndividualAddress>,
        can_ask: bool,
    ) -> Option<Choice> {
        let palette = Palette::from_ui(ui);
        let mut choice = None;

        if let Some(Outcome::Behind(behind)) = entered.and_then(|entered| self.outcomes.get(&entered)) {
            Panel::bottom("lower number").resizable(false).show(ui, |ui| {
                let question = (texts().inspect_behind)(behind.reported);
                ui.add(Label::new(RichText::new(question).color(palette.warning)).wrap());
                if ui.add_enabled(can_ask, Button::new(texts().accept_lower_number)).clicked() {
                    choice = Some(Choice::Accept(*behind));
                }
            });
        }

        let mut table = TableBuilder::new(ui)
            .id_salt("secured devices")
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .cell_margin(Margin::symmetric(4, 0))
            .auto_shrink(false)
            .min_scrolled_height(0.0)
            .max_scroll_height(f32::INFINITY)
            .cell_layout(Layout::left_to_right(Align::Center));
        for width in COLUMN_WIDTHS {
            table = table.column(TableColumn::initial(width).at_least(24.0).clip(true));
        }
        let table = table.column(TableColumn::remainder().at_least(120.0).clip(true));

        let table = table.header(ROW_HEIGHT, |mut header| {
            for title in texts().security_columns {
                let (_, response) = header.col(|ui| {
                    ui.add(Label::new(RichText::new(title).strong()).truncate());
                });
                response.widget_info(|| WidgetInfo::labeled(accesskit::Role::ColumnHeader, true, title));
            }
        });
        let devices: Vec<_> = self.secured.iter().copied().collect();
        table.body(|body| {
            body.rows(ROW_HEIGHT, devices.len(), |mut drawn| {
                let device = devices[drawn.index()];
                let is_entered = entered == Some(device);
                drawn.set_selected(is_entered);

                let outcome = self.outcomes.get(&device);
                let (ours, its) = match outcome {
                    Some(Outcome::Synchronized(sequences)) => {
                        (numbers_text(sequences.ours), sequences.device.map(numbers_text).unwrap_or_default())
                    }
                    Some(Outcome::Behind(behind)) => (String::new(), behind.reported.to_string()),
                    _ => Default::default(),
                };
                let (result, colour) = match outcome {
                    _ if asked == Some(device) => (texts().inspect_under_way, None),
                    Some(Outcome::Synchronized(_)) => (texts().security_synchronized, None),
                    Some(Outcome::Behind(_)) => (texts().security_behind, Some(palette.warning)),
                    Some(Outcome::Failed(reason)) => (reason.as_str(), Some(palette.error)),
                    None => ("", None),
                };
                let address = device.to_string();
                let cells = [&address, names.device_name(device).unwrap_or_default(), &ours, &its, result];

                for (column, cell) in cells.into_iter().enumerate() {
                    drawn.col(|ui| {
                        let text = RichText::new(cell);
                        let text = match colour.filter(|_| column == cells.len() - 1) {
                            Some(colour) => text.color(colour),
                            None => text,
                        };
                        // The whole of a long reason is shown under the pointer.
                        ui.add(Label::new(text).truncate());
                    });
                }

                let response = drawn.response();
                response.widget_info(|| {
                    let texts: Vec<&str> = cells.into_iter().filter(|text| !text.is_empty()).collect();

                    WidgetInfo::selected(accesskit::Role::Row, true, is_entered, texts.join(" "))
                });
                if response.clicked() {
                    choice = Some(Choice::Device(device));
                }
            });
        });

        choice
    }
}

/// A number before and after, or once if it stayed.
fn numbers_text((before, after): (u64, u64)) -> String {
    if before == after { after.to_string() } else { format!("{before} {} {after}", icons::BECOMES) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(behind: Option<SequenceBehind>) -> Inspection {
        let mut inspection = Inspection::default();
        inspection.state = InspectionState::Failed("nothing answers".to_owned());
        inspection.behind = behind;

        inspection
    }

    #[test]
    fn a_device_keeps_its_outcome_while_others_are_asked() {
        let [button, actuator, sensor] = [1, 2, 3].map(|last| IndividualAddress::new(1, 1, last));
        let behind = SequenceBehind { serial: [0, 0xFA, 0, 0, 0, 1], reported: 5 };
        let mut panel = SecurityPanel::default();
        panel.know([button, actuator, sensor].into());

        panel.take(button, &failed(None), true);
        // Any request finds out about the lower number.
        panel.take(actuator, &failed(Some(behind)), false);
        // This says nothing about the numbers.
        panel.take(sensor, &failed(None), false);
        assert!(matches!(&panel.outcomes[&button], Outcome::Failed(reason) if reason == "nothing answers"));
        assert!(panel.is_behind(actuator));
        assert!(!panel.outcomes.contains_key(&sensor));

        panel.know([button, actuator, sensor].into());
        assert!(panel.is_behind(actuator), "nothing changed");
        panel.know([actuator].into());
        assert!(!panel.is_behind(actuator), "it can be a device of another project");
    }
}
