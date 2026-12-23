//! The window: a tab for the start page, one for each open project, and the
//! page of the active tab below them.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::thread;

use eframe::egui::color_picker::{Alpha, color_picker_color32};
use eframe::egui::containers::menu::{MenuButton, MenuConfig};
use eframe::egui::{
    Align, Align2, Button, Color32, Context, CornerRadius, FontId, Frame, Id, Label, Layout, Margin, Modal, Panel,
    PopupCloseBehavior, RichText, Sense, Stroke, StrokeKind, ThemePreference, Ui, UiBuilder, ViewportCommand,
    WidgetInfo, accesskit, vec2,
};
use eframe::{Storage, get_value, set_value};
use rfd::AsyncFileDialog;
use zweidraehte_editor::{ProjectEditor, Session, SessionSettings, error_message};

use crate::connection::Interfaces;
use crate::home::{self, HomeAction, RecentProject, RecentProjects, project_name};
use crate::theme::{COLOURS, DEFAULT_COLOUR, Palette, bold_family, strong};
use crate::widgets::{icon_button, message_bar};
use crate::workspace::Workspace;
use crate::{icons, theme};

const RECENT_PROJECTS: &str = "recent_projects";
const COLOUR: &str = "colour";

const BAR_HEIGHT: f32 = 46.0;

/// Which tab is in front.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Home,
    Project(usize),
}

/// What is to be closed once the user has decided about unsaved edits.
#[derive(Debug, Clone, Copy)]
enum Closing {
    Project(usize),
    Window,
}

enum Answer {
    Save,
    Drop,
    Cancel,
}

pub struct App {
    page: Page,
    projects: Vec<Workspace>,
    recent: RecentProjects,
    /// The colour both themes are derived from.
    colour: Color32,
    interfaces: Interfaces,
    /// The file dialog while it is open. It runs beside the window, which
    /// goes on drawing.
    picked: Option<Receiver<Option<PathBuf>>>,
    /// Why the last project could not be opened.
    problem: Option<String>,
    closing: Option<Closing>,
    /// The user has decided, so the window closes the next time.
    may_quit: bool,
}

impl App {
    pub fn new(context: &Context, storage: Option<&dyn Storage>) -> Self {
        let [r, g, b] = storage.and_then(|storage| get_value(storage, COLOUR)).unwrap_or([
            DEFAULT_COLOUR.r(),
            DEFAULT_COLOUR.g(),
            DEFAULT_COLOUR.b(),
        ]);
        let colour = Color32::from_rgb(r, g, b);
        theme::install(context, colour);

        Self {
            colour,
            page: Page::Home,
            projects: Vec::new(),
            recent: storage.and_then(|storage| get_value(storage, RECENT_PROJECTS)).unwrap_or_default(),
            interfaces: Interfaces::default(),
            picked: None,
            problem: None,
            closing: None,
            may_quit: false,
        }
    }

    pub fn save(&self, storage: &mut dyn Storage) {
        set_value(storage, RECENT_PROJECTS, &self.recent);
        set_value(storage, COLOUR, &[self.colour.r(), self.colour.g(), self.colour.b()]);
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

    /// Close a project, or ask what becomes of its edits first.
    ///
    /// TODO: Running operations need a question too, once there are any.
    fn ask_to_close(&mut self, index: usize) {
        if self.projects[index].has_unsaved_edits() {
            self.page = Page::Project(index);
            self.closing = Some(Closing::Project(index));
        } else {
            self.close(index);
        }
    }

    /// Hold the window open while a project has unsaved edits, and ask.
    fn guard_window(&mut self, context: &Context) {
        let is_closing = context.input(|input| input.viewport().close_requested());

        if is_closing && !self.may_quit && self.projects.iter().any(Workspace::has_unsaved_edits) {
            context.send_viewport_cmd(ViewportCommand::CancelClose);
            self.closing = Some(Closing::Window);
        }
    }

    fn show_closing_question(&mut self, ui: &Ui) {
        let Some(closing) = self.closing else { return };

        let unsaved: Vec<usize> = match closing {
            Closing::Project(index) => vec![index],
            Closing::Window => (0..self.projects.len()).filter(|i| self.projects[*i].has_unsaved_edits()).collect(),
        };
        let names: Vec<String> =
            unsaved.iter().map(|index| project_name(self.projects[*index].session().editor().path())).collect();

        let mut answer = None;
        let modal = Modal::new(Id::unique("closing")).show(ui.ctx(), |ui| {
            ui.set_max_width(420.0);
            ui.label(strong(format!("Save the edits in {}?", names.join(", "))));
            ui.add_space(12.0);

            ui.horizontal(|ui| {
                if ui.button("Save").clicked() {
                    answer = Some(Answer::Save);
                }

                if ui.button("Do not save").clicked() {
                    answer = Some(Answer::Drop);
                }

                if ui.button("Cancel").clicked() {
                    answer = Some(Answer::Cancel);
                }
            });
        });

        // A click beside the question, or Escape, is a no.
        let answer = answer.or(modal.should_close().then_some(Answer::Cancel));
        let Some(answer) = answer else { return };
        self.closing = None;

        // A project that cannot be saved stays open and says why.
        let may_close = match answer {
            Answer::Save => {
                let failed = unsaved.iter().copied().find(|index| !self.projects[*index].save());
                if let Some(index) = failed {
                    self.page = Page::Project(index);
                }

                failed.is_none()
            }
            Answer::Drop => true,
            Answer::Cancel => false,
        };

        match closing {
            Closing::Project(index) if may_close => self.close(index),
            Closing::Window if may_close => {
                self.may_quit = true;
                ui.ctx().send_viewport_cmd(ViewportCommand::Close);
            }
            _ => {}
        }
    }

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
        self.guard_window(&ui.ctx().clone());
        self.show_closing_question(ui);

        let palette = Palette::from_ui(ui);
        let bar = Frame::new().fill(palette.title).inner_margin(Margin { left: 8, right: 8, top: 6, bottom: 0 });
        Panel::top("projects")
            .exact_size(BAR_HEIGHT)
            .show_separator_line(false)
            .frame(bar)
            .show(ui, |ui| self.show_bar(ui));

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

        if message_bar(ui, "problem", icons::PROBLEM, palette.error, problem) {
            self.problem = None;
        }
    }

    fn show_bar(&mut self, ui: &mut Ui) {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            self.show_theme_menu(ui);

            ui.with_layout(Layout::left_to_right(Align::Max), |ui| {
                let palette = Palette::from_ui(ui);
                ui.spacing_mut().item_spacing.x = 4.0;

                let (area, _) = ui.allocate_exact_size(vec2(130.0, 40.0), Sense::hover());
                let font = FontId::new(17.0, bold_family());
                ui.painter().text(area.left_center(), Align2::LEFT_CENTER, "zweidraehte", font, palette.on_title);

                if window_tab(ui, self.page == Page::Home, icons::HOME, "Projects", None).is_some() {
                    self.page = Page::Home;
                }

                let mut to_close = None;
                for (index, project) in self.projects.iter().enumerate() {
                    let name = project_name(project.session().editor().path());
                    let is_active = self.page == Page::Project(index);
                    let summary = if project.has_unsaved_edits() {
                        format!("Unsaved edits · {}", project.summary())
                    } else {
                        project.summary()
                    };

                    match window_tab(ui, is_active, icons::PROJECT.glyph, &name, Some(summary)) {
                        Some(TabClick::Show) => self.page = Page::Project(index),
                        Some(TabClick::Close) => to_close = Some(index),
                        None => {}
                    }
                }

                if let Some(index) = to_close {
                    self.ask_to_close(index);
                }
            });
        });
    }

    /// The menu for the theme and the colour. egui keeps the theme with the
    /// state of the window.
    fn show_theme_menu(&mut self, ui: &mut Ui) {
        let choices = [
            (ThemePreference::System, icons::FOLLOW_SYSTEM, "Like the system"),
            (ThemePreference::Light, icons::LIGHT, "Light"),
            (ThemePreference::Dark, icons::DARK, "Dark"),
        ];

        let chosen = ui.options(|options| options.theme_preference);
        let icon = choices.iter().find(|(choice, ..)| *choice == chosen).map_or(icons::FOLLOW_SYSTEM, |found| found.1);
        let palette = Palette::from_ui(ui);
        let label = RichText::new(format!("{icon}  {}", icons::COLLAPSE)).size(16.0).color(palette.on_title);

        // The menu stays open while colours are tried out.
        let button = MenuButton::from_button(Button::new(label).fill(palette.title_tab).stroke(Stroke::NONE))
            .config(MenuConfig::new().close_behavior(PopupCloseBehavior::CloseOnClickOutside));

        let (response, _) = button.ui(ui, |ui| {
            for (choice, icon, label) in choices {
                if ui.selectable_label(choice == chosen, format!("{icon}  {label}")).clicked() {
                    ui.ctx().set_theme(choice);
                }
            }

            ui.separator();
            self.show_colours(ui);
        });
        response.widget_info(|| WidgetInfo::labeled(accesskit::Role::Button, true, "Theme"));
        response.on_hover_text("Theme and colour");
    }

    fn show_colours(&mut self, ui: &mut Ui) {
        let before = self.colour;
        ui.label(strong("Colour"));

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;

            for (name, colour) in COLOURS {
                let (area, response) = ui.allocate_exact_size(vec2(22.0, 22.0), Sense::click());
                let is_chosen = self.colour == colour;
                response.widget_info(|| WidgetInfo::selected(accesskit::Role::RadioButton, true, is_chosen, name));

                ui.painter().circle_filled(area.center(), 9.0, colour);
                if is_chosen || response.hovered() {
                    ui.painter().circle_stroke(area.center(), 10.5, (1.5, ui.visuals().text_color()));
                }

                if response.on_hover_text(name).clicked() {
                    self.colour = colour;
                }
            }
        });
        ui.add_space(4.0);

        // In the menu itself, since a window of its own would close it.
        ui.collapsing("Another colour", |ui| color_picker_color32(ui, &mut self.colour, Alpha::Opaque));

        if self.colour != before {
            theme::set_colour(ui.ctx(), self.colour);
        }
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
    let (fill, text, text_weak) = if is_active {
        (palette.panel, palette.text, palette.text_weak)
    } else {
        (palette.title_tab, palette.on_title, palette.on_title)
    };
    let edge = if response.hovered() { Stroke::new(1.0, text) } else { Stroke::NONE };
    let corners = CornerRadius { nw: 3, ne: 3, sw: 0, se: 0 };
    ui.painter().rect(area, corners, fill, edge, StrokeKind::Inside);

    let builder = UiBuilder::new().max_rect(area.shrink2(vec2(10.0, 2.0)));
    let is_closed = ui
        .scope_builder(builder.layout(Layout::right_to_left(Align::Center)), |ui| {
            ui.spacing_mut().item_spacing = vec2(8.0, 0.0);
            ui.visuals_mut().widgets.inactive.fg_stroke.color = text;
            let is_closed =
                summary.is_some() && icon_button(ui, true, icons::CLOSE, &format!("Close {name}")).clicked();

            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                let colour = if is_active { palette.accent } else { palette.on_title };
                ui.label(RichText::new(icon).size(18.0).color(colour));

                let Some(summary) = &summary else {
                    ui.label(strong(name).color(text));
                    return;
                };

                ui.vertical(|ui| {
                    ui.add_space(2.0);
                    ui.add(Label::new(strong(name).color(text)).truncate());
                    let summary = RichText::new(summary).small().color(text_weak);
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
