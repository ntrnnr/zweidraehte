//! Opening and saving the recording.

use std::path::{Path, PathBuf};

use chrono::Local;
use eframe::egui::{Button, Frame, Label, Panel, RichText, Ui};
use rfd::AsyncFileDialog;
use zweidraehte_editor::error_message;
use zweidraehte_editor::monitor::{Capture, CaptureFormat, Recording};

use super::filter::Rows;
use crate::files::FilePicker;
use crate::icons;
use crate::language::texts;
use crate::theme::Palette;

/// What the file dialog is open for.
enum Purpose {
    Open,
    Save(CaptureFormat),
    /// What the filter showed when this was chosen. It can be another one by
    /// the time that the file has a name.
    SaveShown(CaptureFormat, Recording),
}

/// How the last file went, unless there is nothing to say about it.
enum Outcome {
    Failed(String),
    Skipped(String),
}

#[derive(Default)]
pub struct MonitorFiles {
    picker: FilePicker<Purpose>,
    outcome: Option<Outcome>,
}

impl MonitorFiles {
    /// `can_open` is false while the interface would go on adding to what was
    /// opened, and `is_complete` while the filter still looks for `rows`.
    pub fn show_menu(&mut self, ui: &mut Ui, can_open: bool, rows: &Rows<'_>, is_complete: bool) {
        let label = format!("{}  {}", texts().monitor_file, icons::COLLAPSE);

        ui.menu_button(label, |ui| {
            let open = Button::new(format!("{} {}", icons::OPEN, texts().monitor_file_open));
            let open = ui.add_enabled(can_open, open).on_hover_text(texts().monitor_file_open_help);
            if open.on_disabled_hover_text(texts().monitor_file_stop_first).clicked() {
                let dialog = AsyncFileDialog::new()
                    .set_title(texts().monitor_file_open)
                    .add_filter(texts().monitor_log_files, &[CaptureFormat::Log.extension()])
                    .pick_file();
                self.picker.show(ui.ctx(), Purpose::Open, dialog);
            }

            let can_save = !rows.recording.is_empty();
            for (format, icon, title) in [
                (CaptureFormat::Log, icons::SAVE, texts().monitor_file_save),
                (CaptureFormat::Pcapng, icons::EXPORT, texts().monitor_file_export),
            ] {
                let save = ui.add_enabled(can_save, Button::new(format!("{icon} {title}")));
                if save.on_hover_text(texts().monitor_file_save_help).clicked() {
                    self.ask_for_name(ui, title, format, Purpose::Save(format));
                }
            }

            if !rows.is_filtered() {
                return;
            }
            ui.separator();
            for (format, icon, title) in [
                (CaptureFormat::Log, icons::SAVE, texts().monitor_file_save_shown),
                (CaptureFormat::Pcapng, icons::EXPORT, texts().monitor_file_export_shown),
            ] {
                let save = ui.add_enabled(is_complete && rows.len() > 0, Button::new(format!("{icon} {title}")));
                if save.on_hover_text(texts().monitor_file_save_shown_help).clicked() {
                    self.ask_for_name(ui, title, format, Purpose::SaveShown(format, rows.to_recording()));
                }
            }
        });
    }

    fn ask_for_name(&mut self, ui: &Ui, title: &str, format: CaptureFormat, purpose: Purpose) {
        let kind = match format {
            CaptureFormat::Log => texts().monitor_log_files,
            _ => format.extension(),
        };
        let name = Local::now().format("monitor-%Y-%m-%d-%H%M");
        let dialog = AsyncFileDialog::new()
            .set_title(title)
            .add_filter(kind, &[format.extension()])
            .set_file_name(format!("{name}.{}", format.extension()))
            .save_file();

        self.picker.show(ui.ctx(), purpose, dialog);
    }

    /// Do what a file was chosen for. Returns whether the recording is another
    /// one now.
    pub fn take(&mut self, capture: &mut Capture) -> bool {
        let Some((purpose, files)) = self.picker.take() else { return false };
        let Some(file) = files.into_iter().next() else { return false };

        match purpose {
            Purpose::Open => self.open(capture, &file),
            Purpose::Save(format) => {
                self.save(capture.recording(), file, format);
                false
            }
            Purpose::SaveShown(format, recording) => {
                self.save(&recording, file, format);
                false
            }
        }
    }

    pub fn open(&mut self, capture: &mut Capture, file: &Path) -> bool {
        let opened = capture.open(file);
        self.outcome = match &opened {
            Ok(0) => None,
            Ok(skipped) => Some(Outcome::Skipped((texts().monitor_file_skipped)(*skipped))),
            Err(error) => Some(Outcome::Failed((texts().monitor_file_not_opened)(&error_message(error)))),
        };

        opened.is_ok()
    }

    /// The name is used as it was entered: that is the one for which the dialog
    /// asked whether to replace a file.
    pub fn save(&mut self, recording: &Recording, file: PathBuf, format: CaptureFormat) {
        let saved = recording.save(&file, format);

        self.outcome =
            saved.err().map(|error| Outcome::Failed((texts().monitor_file_not_saved)(&error_message(&error))));
    }

    pub fn show_outcome(&mut self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);
        let (text, colour) = match &self.outcome {
            Some(Outcome::Failed(text)) => (text, palette.error),
            Some(Outcome::Skipped(text)) => (text, palette.warning),
            None => return,
        };

        let mut is_read = false;
        let frame = Frame::new().fill(palette.panel).inner_margin(8);
        Panel::top("monitor file").frame(frame).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(RichText::new(text).color(colour)).wrap());
                is_read = ui.button(texts().monitor_file_understood).clicked();
            });
        });
        if is_read {
            self.outcome = None;
        }
    }
}
