//! A desktop editor for KNX projects.
//!
//! Everything that is not drawing is in `zweidraehte-editor`, which other
//! front ends use as well: the project with its edits, and the queue of
//! operations on the bus.

#![forbid(unsafe_code)]
#![cfg_attr(all(target_os = "windows", not(debug_assertions)), windows_subsystem = "windows")]

mod adding;
mod app;
mod catalog;
mod certificates;
mod columns;
mod comparison;
mod connection;
mod contents;
mod creating;
mod data_types;
mod details;
mod dialog;
mod drag;
mod expert;
mod exporting;
mod files;
mod functions;
mod header;
mod hex;
mod highlight;
mod home;
mod icons;
mod importing;
mod interfaces;
mod key_change;
mod language;
mod layout;
mod logo;
mod monitor;
mod navigation;
mod network;
mod operations;
mod panes;
mod parameters;
mod picker;
mod properties;
mod renumber;
mod report;
mod routing;
mod secrets;
mod security;
mod server;
mod settings;
mod status;
mod structure;
mod table;
mod theme;
mod trades;
mod tree;
mod widgets;
mod workspace;

#[cfg(test)]
mod tests;

use std::path::PathBuf;

use clap::Parser;
use eframe::egui::{Ui, ViewportBuilder};
use eframe::glow::Context;
use eframe::{NativeOptions, Renderer, Storage};
use sys_locale::get_locale;
use zweidraehte_ets_files::master_data::cached_documents;

use app::App;
use language::Language;
use logo::window_icon;
use theme::DEFAULT_COLOUR;

/// Desktop editor for KNX projects
#[derive(Parser)]
struct Arguments {
    /// The projects to open
    #[arg(value_name = "FILE")]
    projects: Vec<PathBuf>,
}

struct Window(App);

impl eframe::App for Window {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.0.show(ui);
    }

    fn save(&mut self, storage: &mut dyn Storage) {
        self.0.save(storage);
    }

    fn on_exit(&mut self, _gl: Option<&Context>) {
        self.0.end_monitor();
    }
}

fn main() -> eframe::Result {
    let arguments = Arguments::parse();

    let language = get_locale().map_or(Language::English, |locale| Language::for_locale(&locale));

    let options = NativeOptions {
        viewport: ViewportBuilder::default()
            .with_app_id("zweidraehte-ui")
            .with_title("zweidraehte")
            .with_icon(window_icon(DEFAULT_COLOUR))
            .with_inner_size([1440.0, 960.0])
            .with_min_inner_size([960.0, 600.0]),
        // The other renderer, wgpu, would bring in many more dependencies
        // for the same picture.
        renderer: Renderer::Glow,
        ..NativeOptions::default()
    };

    eframe::run_native(
        "zweidraehte-ui",
        options,
        Box::new(move |context| {
            let mut app = App::new(&context.egui_ctx, context.storage, language);
            app.look_up_names_in(cached_documents());
            app.search_interfaces(&context.egui_ctx);
            for path in &arguments.projects {
                app.open(path);
            }

            Ok(Box::new(Window(app)))
        }),
    )
}
