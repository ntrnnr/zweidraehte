//! Looking for devices: which addresses are in use, and which devices are in
//! programming mode or have a serial number.
//!
//! A row leads to the page of its device. Devices of the project that did not
//! answer are listed as well, as those are what one often looks for.

use std::collections::BTreeMap;
use std::ops::RangeInclusive;

use eframe::egui::{Align, Button, Label, Layout, Margin, RichText, Sense, Ui, WidgetInfo, accesskit};
use egui_extras::{Column as TableColumn, TableBuilder};
use zweidraehte_client::IndividualAddress;
use zweidraehte_editor::monitor::SearchRequest;
use zweidraehte_inspect::{Findings, InProgrammingMode, Presence};

use super::composer::{read_octets, text_field};
use super::names::Names;
use crate::icons;
use crate::language::texts;
use crate::theme::Palette;

const ADDRESS_WIDTH: f32 = 80.0;
const SERIAL_WIDTH: f32 = 130.0;
const ROW_HEIGHT: f32 = 24.0;
/// Address, name, mask and serial number. The remark has the rest.
const COLUMN_WIDTHS: [f32; 4] = [90.0, 280.0, 70.0, 140.0];

#[derive(Default)]
pub struct SearchPanel {
    start: String,
    end: String,
    serial: String,
    pub findings: Findings,
    /// The range of the last scan, to tell how far it is.
    scanned: Option<RangeInclusive<IndividualAddress>>,
}

struct Row {
    address: IndividualAddress,
    name: String,
    mask: String,
    serial: String,
    remark: &'static str,
    is_warning: bool,
    /// There is one device at the address, and it is not ourselves.
    can_be_opened: bool,
}

impl SearchPanel {
    /// Suggest the line of `address`, unless there is something typed already.
    pub fn suggest(&mut self, address: Option<IndividualAddress>) {
        if self.start.is_empty() && self.end.is_empty() {
            let IndividualAddress([line, _]) = address.unwrap_or(IndividualAddress::new(1, 1, 0));

            (self.start, self.end) =
                (IndividualAddress([line, 0]).to_string(), IndividualAddress([line, 255]).to_string());
        }
    }

    pub fn show_bar(&mut self, ui: &mut Ui, can_ask: bool) -> Option<SearchRequest> {
        let mut request = None;

        text_field(ui, texts().search_from, "first address", &mut self.start, "1.1.0", ADDRESS_WIDTH);
        text_field(ui, texts().inspect_end, "last address", &mut self.end, "1.1.255", ADDRESS_WIDTH);
        let addresses = self.start.trim().parse().ok().zip(self.end.trim().parse().ok());
        let range = addresses.map(|(first, last)| first..=last).filter(|range| !range.is_empty());
        let scan = Button::new(format!("{} {}", icons::SEARCH, texts().search_scan));
        let scan = ui.add_enabled(can_ask && range.is_some(), scan).on_hover_text(texts().search_scan_help);
        if scan.clicked()
            && let Some(range) = range
        {
            self.scanned = Some(range.clone());
            request = Some(SearchRequest::Addresses(range));
        }

        if ui
            .add_enabled(
                can_ask,
                Button::new(format!("{} {}", icons::PROGRAMMING_MODE, texts().search_programming_mode)),
            )
            .on_hover_text(texts().search_programming_mode_help)
            .clicked()
        {
            request = Some(SearchRequest::ProgrammingMode);
        }

        text_field(ui, texts().serial_number, "searched serial number", &mut self.serial, "00FA01020304", SERIAL_WIDTH);
        let serial = read_octets(&self.serial).ok().and_then(|octets| <[u8; 6]>::try_from(octets).ok());
        let find = ui.add_enabled(
            can_ask && serial.is_some(),
            Button::new(format!("{} {}", icons::SEARCH, texts().search_find)),
        );
        if find.clicked()
            && let Some(serial) = serial
        {
            request = Some(SearchRequest::SerialNumber(serial));
        }
        if request.as_ref().is_some_and(|request| !matches!(request, SearchRequest::Addresses(_))) {
            self.scanned = None;
        }

        request
    }

    /// Draw what was found. Returns the device whose row was clicked, if
    /// one `can_open` it: the page stays with a request until it is through.
    pub fn show(&self, ui: &mut Ui, names: &Names, can_open: bool) -> Option<IndividualAddress> {
        if let Some(range) = &self.scanned {
            let all = usize::from(u16::from_be_bytes(range.end().0) - u16::from_be_bytes(range.start().0)) + 1;
            ui.label((texts().search_progress)(self.findings.known_in(range), all));
        }
        // Not to be taken for a search that nobody made.
        if self.findings.in_programming_mode.as_ref().is_some_and(Vec::is_empty) {
            ui.label(texts().search_none_in_programming_mode);
        }
        if let Some((serial, found)) = &self.findings.with_serial
            && found.is_empty()
        {
            ui.label((texts().search_no_serial)(&serial_text(serial)));
        }

        let rows = self.rows(names);
        if rows.is_empty() {
            if self.findings == Findings::default() {
                ui.weak(texts().search_nothing_yet);
            }
            return None;
        }

        let palette = Palette::from_ui(ui);
        let mut table = TableBuilder::new(ui)
            .id_salt("found devices")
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

        let mut clicked = None;
        let table = table.header(ROW_HEIGHT, |mut header| {
            for title in texts().search_columns {
                let (_, response) = header.col(|ui| {
                    ui.add(Label::new(RichText::new(title).strong()).truncate());
                });
                response.widget_info(|| WidgetInfo::labeled(accesskit::Role::ColumnHeader, true, title));
            }
        });
        table.body(|body| {
            body.rows(ROW_HEIGHT, rows.len(), |mut drawn| {
                let row = &rows[drawn.index()];
                let address = row.address.to_string();
                let cells = [&address, &row.name, &row.mask, &row.serial, row.remark];

                for (column, cell) in cells.into_iter().enumerate() {
                    drawn.col(|ui| {
                        let text = RichText::new(cell);
                        let is_coloured = row.is_warning && column == cells.len() - 1;
                        let text = if is_coloured { text.color(palette.warning) } else { text };
                        ui.add(Label::new(text).truncate());
                    });
                }

                let response = drawn.response();
                response.widget_info(|| {
                    let texts: Vec<&str> = cells.into_iter().filter(|text| !text.is_empty()).collect();

                    WidgetInfo::labeled(accesskit::Role::Row, true, texts.join(" "))
                });
                if row.can_be_opened && can_open && response.on_hover_text(texts().search_open).clicked() {
                    clicked = Some(row.address);
                }
            });
        });

        clicked
    }

    fn rows(&self, names: &Names) -> Vec<Row> {
        let Findings { present, vacant, in_programming_mode, with_serial, .. } = &self.findings;
        let row = |address, remark| Row {
            address,
            name: names.device_name(address).unwrap_or_default().to_owned(),
            mask: String::new(),
            serial: String::new(),
            remark,
            is_warning: false,
            can_be_opened: true,
        };
        let mut rows: BTreeMap<IndividualAddress, Vec<Row>> = BTreeMap::new();

        for (&address, presence) in present {
            let found = match presence {
                Presence::Ours => Row { can_be_opened: false, ..row(address, texts().search_ours) },
                Presence::Device { mask_version: Some(mask) } => {
                    Row { mask: format!("{mask:04X}"), ..row(address, "") }
                }
                Presence::Device { mask_version: None } => row(address, texts().search_no_mask),
            };
            rows.insert(address, vec![found]);
        }
        for &address in vacant {
            if names.device_name(address).is_some() {
                rows.insert(address, vec![Row { is_warning: true, ..row(address, texts().search_no_answer) }]);
            }
        }

        if let Some((serial, addresses)) = with_serial {
            for &address in addresses {
                let found = rows.entry(address).or_default();
                if found.is_empty() {
                    found.push(row(address, ""));
                }
                // It answered now, whatever a scan before that found.
                found[0].serial = serial_text(serial);
                if found[0].is_warning {
                    (found[0].is_warning, found[0].remark) = (false, "");
                }
            }
        }

        // Each device of its own. Several can have the same address, and no
        // connection to one of them is possible then.
        let mut by_address: BTreeMap<IndividualAddress, Vec<&InProgrammingMode>> = BTreeMap::new();
        for device in in_programming_mode.iter().flatten() {
            by_address.entry(device.address).or_default().push(device);
        }
        for (address, devices) in by_address {
            let mask = rows.remove(&address).map(|before| before[0].mask.clone()).unwrap_or_default();
            let is_shared = devices.len() > 1;

            let devices = devices.into_iter().map(|device| {
                let remark = match device.is_active {
                    true if is_shared => texts().search_shared_address,
                    true => texts().search_in_programming_mode,
                    false => texts().search_was_in_programming_mode,
                };

                Row {
                    serial: device.serial.as_ref().map(serial_text).unwrap_or_default(),
                    mask: mask.clone(),
                    is_warning: is_shared && device.is_active,
                    can_be_opened: !is_shared,
                    ..row(address, remark)
                }
            });
            rows.insert(address, devices.collect());
        }

        rows.into_values().flatten().collect()
    }
}

fn serial_text(serial: &[u8; 6]) -> String {
    serial.iter().map(|octet| format!("{octet:02X}")).collect()
}
