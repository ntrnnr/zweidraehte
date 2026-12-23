//! The window: a tab for the start page, one for each open project, and the
//! page of the active tab below them.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::thread;

use eframe::egui::containers::menu::MenuButton;
use eframe::egui::{
    Align, Context, CornerRadius, Frame, Label, Layout, Margin, Panel, RichText, Sense, Stroke, StrokeKind,
    ThemePreference, Ui, UiBuilder, WidgetInfo, accesskit, vec2,
};
use eframe::{Storage, get_value, set_value};
use rfd::AsyncFileDialog;
use zweidraehte_editor::{ProjectEditor, Session, SessionSettings, error_message};

use crate::connection::Interfaces;
use crate::home::{self, HomeAction, RecentProject, RecentProjects, project_name};
use crate::theme::Palette;
use crate::widgets::icon_button;
use crate::workspace::Workspace;
use crate::{icons, theme};

const RECENT_PROJECTS: &str = "recent_projects";

/// Which tab is in front.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Home,
    Project(usize),
}

pub struct App {
    page: Page,
    projects: Vec<Workspace>,
    recent: RecentProjects,
    interfaces: Interfaces,
    /// The file dialog while it is open. It runs beside the window, which
    /// goes on drawing.
    picked: Option<Receiver<Option<PathBuf>>>,
    /// Why the last project could not be opened.
    problem: Option<String>,
}

impl App {
    pub fn new(context: &Context, storage: Option<&dyn Storage>) -> Self {
        theme::install(context);

        Self {
            page: Page::Home,
            projects: Vec::new(),
            recent: storage.and_then(|storage| get_value(storage, RECENT_PROJECTS)).unwrap_or_default(),
            interfaces: Interfaces::default(),
            picked: None,
            problem: None,
        }
    }

    pub fn save(&self, storage: &mut dyn Storage) {
        set_value(storage, RECENT_PROJECTS, &self.recent);
    }

    // ================================================================================
    // Opening and closing projects
    // ================================================================================

    /// Open the project in `path`, or go to its tab where it is open.
    pub fn open(&mut self, path: &Path) {
        // The same file by another name is the same project. A path that
        // does not resolve is left for the attempt to read it to report.
        let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        self.problem = None;

        if let Some(index) = self.projects.iter().position(|project| project.session().editor().path() == path) {
            self.page = Page::Project(index);
            return;
        }

        let editor = match ProjectEditor::open(&path) {
            Ok(editor) => editor,
            Err(error) => {
                self.problem = Some(format!("{} cannot be opened: {}", path.display(), error_message(&error)));
                return;
            }
        };

        self.recent.remember(RecentProject { devices: editor.project().devices.len(), path });
        self.projects.push(Workspace::new(Session::new(editor, SessionSettings::default())));
        self.page = Page::Project(self.projects.len() - 1);
    }

    /// Why the last project could not be opened.
    #[cfg(test)]
    pub fn problem(&self) -> Option<&str> {
        self.problem.as_deref()
    }

    /// TODO: Ask first where there are unsaved edits or running operations.
    /// Neither can come up before the window edits and programs.
    fn close(&mut self, index: usize) {
        self.projects.remove(index);

        self.page = match self.page {
            Page::Project(active) if active > index => Page::Project(active - 1),
            Page::Project(active) if active == index => Page::Home,
            page => page,
        };
    }

    /// Show the file dialog of the system.
    fn pick_project(&mut self, context: &Context) {
        if self.picked.is_some() {
            return;
        }

        // The dialog has to be made on the thread of the window on some
        // systems, but may be waited for on another one.
        let dialog = AsyncFileDialog::new().set_title("Open project").add_filter("KNX project", &["knx"]).pick_file();
        let (sender, receiver) = channel();
        let context = context.clone();

        thread::spawn(move || {
            let file = pollster::block_on(dialog).map(|file| file.path().to_path_buf());

            // Without a receiver the window is gone, and nobody asks.
            let _ = sender.send(file);
            context.request_repaint();
        });

        self.picked = Some(receiver);
    }

    fn take_files(&mut self, context: &Context) {
        if let Some(result) = self.picked.as_ref().and_then(|receiver| receiver.try_recv().ok()) {
            self.picked = None;

            if let Some(path) = result {
                self.open(&path);
            }
        }

        let dropped = context.input(|input| input.raw.dropped_files.clone());
        for file in dropped {
            self.open(file.path());
        }
    }

    // ================================================================================
    // Drawing
    // ================================================================================

    pub fn show(&mut self, ui: &mut Ui) {
        self.take_files(&ui.ctx().clone());
        self.interfaces.poll(ui);

        let palette = Palette::from_ui(ui);
        let bar = Frame::new().fill(palette.chrome).inner_margin(Margin { left: 8, right: 8, top: 6, bottom: 0 });
        Panel::top("projects").exact_size(46.0).show_separator_line(false).frame(bar).show(ui, |ui| self.show_bar(ui));

        self.show_problem(ui);

        match self.page {
            Page::Home => match home::show(ui, &self.recent) {
                Some(HomeAction::Pick) => self.pick_project(&ui.ctx().clone()),
                Some(HomeAction::Open(path)) => self.open(&path),
                Some(HomeAction::Forget(path)) => self.recent.forget(&path),
                None => {}
            },

            // Each project has scroll positions and pane sizes of its own.
            Page::Project(index) => {
                let project = &mut self.projects[index];
                let name = project.session().editor().path().to_path_buf();

                ui.push_id(name, |ui| project.show(ui, &mut self.interfaces));
            }
        }
    }

    fn show_problem(&mut self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);
        let Some(problem) = &self.problem else { return };
        let mut is_dismissed = false;

        let bar = Frame::new().fill(palette.panel).inner_margin(8);
        Panel::top("problem").frame(bar).show(ui, |ui| {
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                is_dismissed = icon_button(ui, true, icons::CLOSE, "Dismiss").clicked();

                ui.with_layout(Layout::left_to_right(Align::Min).with_main_wrap(true), |ui| {
                    ui.label(RichText::new(icons::PROBLEM).color(palette.error));
                    ui.label(RichText::new(problem).color(palette.error));
                });
            });
        });

        if is_dismissed {
            self.problem = None;
        }
    }

    fn show_bar(&mut self, ui: &mut Ui) {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            show_theme_menu(ui);

            ui.with_layout(Layout::left_to_right(Align::Max), |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;

                if window_tab(ui, self.page == Page::Home, icons::HOME, "Projects", None).is_some() {
                    self.page = Page::Home;
                }

                let mut to_close = None;
                for (index, project) in self.projects.iter().enumerate() {
                    let name = project_name(project.session().editor().path());
                    let is_active = self.page == Page::Project(index);

                    match window_tab(ui, is_active, icons::PROJECT, &name, Some(project.summary())) {
                        Some(TabClick::Show) => self.page = Page::Project(index),
                        Some(TabClick::Close) => to_close = Some(index),
                        None => {}
                    }
                }

                if let Some(index) = to_close {
                    self.close(index);
                }
            });
        });
    }
}

enum TabClick {
    Show,
    Close,
}

/// A tab in the bar at the top of the window. One with a `summary` is a
/// project: it says below its name what it shows, and can be closed.
fn window_tab(ui: &mut Ui, is_active: bool, icon: &str, name: &str, summary: Option<String>) -> Option<TabClick> {
    let palette = Palette::from_ui(ui);
    let width = if summary.is_some() { 230.0 } else { 112.0 };

    let (area, response) = ui.allocate_exact_size(vec2(width, 40.0), Sense::click());
    response.widget_info(|| WidgetInfo::selected(accesskit::Role::Tab, true, is_active, name));

    // The active tab has the colour of the toolbar and runs into it.
    let fill = match (is_active, response.hovered()) {
        (true, _) => palette.panel,
        (false, true) => palette.hovered,
        (false, false) => palette.chrome,
    };
    let corners = CornerRadius { nw: 6, ne: 6, sw: 0, se: 0 };
    ui.painter().rect(area, corners, fill, Stroke::NONE, StrokeKind::Inside);

    let builder = UiBuilder::new().max_rect(area.shrink2(vec2(10.0, 2.0)));
    let is_closed = ui
        .scope_builder(builder.layout(Layout::right_to_left(Align::Center)), |ui| {
            ui.spacing_mut().item_spacing = vec2(8.0, 0.0);
            let is_closed =
                summary.is_some() && icon_button(ui, true, icons::CLOSE, &format!("Close {name}")).clicked();

            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                let colour = if is_active { palette.accent } else { palette.text_weak };
                ui.label(RichText::new(icon).size(18.0).color(colour));

                let Some(summary) = &summary else {
                    ui.label(name);
                    return;
                };

                ui.vertical(|ui| {
                    ui.add_space(2.0);
                    ui.add(Label::new(name).truncate());
                    let summary = RichText::new(summary).small().color(palette.text_weak);
                    ui.add(Label::new(summary).truncate());
                });
            });

            is_closed
        })
        .inner;

    if is_closed {
        Some(TabClick::Close)
    } else if response.clicked() {
        Some(TabClick::Show)
    } else {
        None
    }
}

/// egui keeps the choice with the state of the window.
fn show_theme_menu(ui: &mut Ui) {
    let choices = [
        (ThemePreference::System, icons::FOLLOW_SYSTEM, "Like the system"),
        (ThemePreference::Light, icons::LIGHT, "Light"),
        (ThemePreference::Dark, icons::DARK, "Dark"),
    ];

    let chosen = ui.options(|options| options.theme_preference);
    let icon = choices.iter().find(|(choice, ..)| *choice == chosen).map_or(icons::FOLLOW_SYSTEM, |(_, icon, _)| icon);

    let (response, _) = MenuButton::new(RichText::new(icon).size(17.0)).ui(ui, |ui| {
        for (choice, icon, label) in choices {
            if ui.selectable_label(choice == chosen, format!("{icon} {label}")).clicked() {
                ui.ctx().set_theme(choice);
                ui.close();
            }
        }
    });
    response.widget_info(|| WidgetInfo::labeled(accesskit::Role::Button, true, "Theme"));
    response.on_hover_text("Theme");
}
