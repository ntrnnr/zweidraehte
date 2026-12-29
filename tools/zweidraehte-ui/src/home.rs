//! The start page: open a project, or one of those opened before.

use std::path::{Path, PathBuf};

use eframe::egui::{
    Align, CentralPanel, CursorIcon, Frame, Label, Layout, RichText, ScrollArea, Sense, StrokeKind, Ui, UiBuilder,
    Vec2, WidgetInfo, accesskit, vec2,
};
use serde::{Deserialize, Serialize};

use crate::icons;
use crate::language::texts;
use crate::theme::{Palette, strong};
use crate::widgets::{draw_on, icon_button};

/// A project that was open, as it is stored between two runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentProject {
    pub path: PathBuf,
    /// How many devices it had when it was last opened.
    pub devices: usize,
}

/// The projects last opened, the latest first.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecentProjects(Vec<RecentProject>);

impl RecentProjects {
    const LIMIT: usize = 24;

    pub fn remember(&mut self, project: RecentProject) {
        self.forget(&project.path);
        self.0.insert(0, project);
        self.0.truncate(Self::LIMIT);
    }

    pub fn forget(&mut self, path: &Path) {
        self.0.retain(|project| project.path != path);
    }

    /// The folder that the project opened last has its own folder in, which is
    /// where the next one is likely to go.
    pub fn folder(&self) -> Option<&Path> {
        self.0.first()?.path.parent()?.parent().filter(|folder| folder.is_dir())
    }

    #[cfg(test)]
    pub fn paths(&self) -> Vec<&Path> {
        self.0.iter().map(|project| project.path.as_path()).collect()
    }
}

/// The name of a project is that of its file.
pub fn project_name(path: &Path) -> String {
    path.file_stem().unwrap_or(path.as_os_str()).to_string_lossy().into_owned()
}

pub enum HomeAction {
    /// Ask about a new project.
    Create,
    /// Let the user pick a project.
    Pick,
    /// Let the user pick a file of ETS.
    Import,
    Open(PathBuf),
    Forget(PathBuf),
}

const CARD: Vec2 = vec2(280.0, 96.0);

pub fn show(ui: &mut Ui, recent: &RecentProjects) -> Option<HomeAction> {
    let palette = Palette::from_ui(ui);
    let mut action = None;

    CentralPanel::default().frame(Frame::new().fill(palette.surface).inner_margin(24)).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(strong(texts().projects).size(17.0));

            if ui.button(format!("{} {}", icons::ADD, texts().new_project)).clicked() {
                action = Some(HomeAction::Create);
            }
            if ui.button(format!("{} {}", icons::OPEN, texts().open_project)).clicked() {
                action = Some(HomeAction::Pick);
            }
            if ui.button(format!("{} {}", icons::IMPORT, texts().import_ets_project)).clicked() {
                action = Some(HomeAction::Import);
            }
        });
        ui.add_space(16.0);

        if recent.0.is_empty() {
            ui.weak(texts().no_projects_yet);
            return;
        }

        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing = vec2(12.0, 12.0);
            ui.horizontal_wrapped(|ui| {
                for project in &recent.0 {
                    if let Some(done) = show_card(ui, project) {
                        action = Some(done);
                    }
                }
            });
        });
    });

    action
}

fn show_card(ui: &mut Ui, project: &RecentProject) -> Option<HomeAction> {
    let palette = Palette::from_ui(ui);
    let name = project_name(&project.path);
    let folder = project.path.parent().unwrap_or(Path::new("")).display().to_string();

    let (area, response) = ui.allocate_exact_size(CARD, Sense::click());
    response.widget_info(|| WidgetInfo::labeled(accesskit::Role::Button, true, (texts().open_named)(&name)));
    let response = response.on_hover_cursor(CursorIcon::PointingHand);

    let (fill, border) =
        if response.hovered() { (palette.hovered, palette.accent) } else { (palette.panel, palette.border) };
    ui.painter().rect(area, 0.0, fill, (1.0, border), StrokeKind::Inside);

    ui.painter().rect_filled(area.with_max_y(area.top() + 4.0), 0.0, palette.accent);

    let inside = area.shrink(12.0);
    let builder = UiBuilder::new().max_rect(inside).layout(Layout::top_down(Align::Min));
    let is_forgotten = draw_on(ui, builder, |ui| {
        ui.spacing_mut().item_spacing = vec2(8.0, 4.0);

        let is_forgotten = ui
            .with_layout(Layout::right_to_left(Align::Min), |ui| {
                let is_forgotten = icon_button(ui, true, icons::FORGET, texts().remove_from_list).clicked();

                ui.with_layout(Layout::left_to_right(Align::Min), |ui| {
                    ui.label(icons::PROJECT.text(&palette, 24.0));
                    ui.add(Label::new(strong(&name).size(15.0)).truncate());
                });

                is_forgotten
            })
            .inner;

        let devices = (texts().device_count)(project.devices);
        ui.label(RichText::new(devices).small().color(palette.text_weak));
        ui.add(Label::new(RichText::new(folder).small().color(palette.text_weak)).truncate());

        is_forgotten
    });

    if is_forgotten {
        Some(HomeAction::Forget(project.path.clone()))
    } else if response.clicked() {
        Some(HomeAction::Open(project.path.clone()))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_project_opened_again_moves_to_the_front() {
        let project = |path: &str| RecentProject { path: path.into(), devices: 1 };
        let mut recent = RecentProjects::default();

        recent.remember(project("house.knx"));
        recent.remember(project("office.knx"));
        recent.remember(project("house.knx"));

        assert_eq!(recent.paths(), [Path::new("house.knx"), Path::new("office.knx")]);
    }
}
