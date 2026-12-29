//! The window: a tab for the start page, one for each open project, and the
//! page of the active tab below them.

use std::path::{Path, PathBuf};

use eframe::egui::{
    Align, CentralPanel, Context, CornerRadius, FontId, Frame, Label, Layout, Margin, Panel, Rect, RichText, Sense,
    Stroke, StrokeKind, Ui, UiBuilder, ViewportCommand, WidgetInfo, accesskit, pos2, vec2,
};
use eframe::{Storage, get_value, set_value};
use rfd::AsyncFileDialog;
use zweidraehte_editor::{ProjectEditor, Session, SessionSettings, error_message};

use crate::connection::Interfaces;
use crate::creating::{Creation, CreationAction};
use crate::dialog::{Choice, Heading, Question, Reason};
use crate::exporting::{Export, ExportAction};
use crate::files::FilePicker;
use crate::home::{self, HomeAction, RecentProject, RecentProjects, project_name};
use crate::importing::{Import, ImportAction};
use crate::language::{Language, set_language, texts};
use crate::logo;
use crate::monitor::{Monitor, MonitorPanes};
use crate::settings::{Settings, set_expert_mode};
use crate::theme::{Palette, bold_family, strong};
use crate::widgets::{draw_on, icon_button, message_bar};
use crate::workspace::Workspace;
use crate::{dialog, icons, theme};

const RECENT_PROJECTS: &str = "recent_projects";
const SETTINGS: &str = "settings";
const MONITOR_PANES: &str = "monitor_panes";

const BAR_HEIGHT: f32 = 46.0;

/// Which tab is in front.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Home,
    Settings,
    /// The traffic on the bus, which needs no project.
    Monitor,
    Project(usize),
}

/// What a file dialog is open for.
#[derive(Debug, Clone, Copy)]
enum Purpose {
    Open,
    Import,
    /// The folder that an imported project goes to.
    ImportInto,
    /// The folder that a new project gets its own folder in.
    CreateIn,
    /// The file for ETS that a project is written to.
    ExportTo,
    /// The key that signs it.
    ConverterKey,
}

/// What is to be closed once the user has decided about unsaved edits.
#[derive(Debug, Clone, Copy)]
enum Closing {
    Project(usize),
    Window,
}

#[derive(Debug, Clone, Copy)]
enum Answer {
    Save,
    Drop,
    Cancel,
}

pub struct App {
    page: Page,
    projects: Vec<Workspace>,
    recent: RecentProjects,
    settings: Settings,
    interfaces: Interfaces,
    monitor: Monitor,
    monitor_panes: MonitorPanes,
    picker: FilePicker<Purpose>,
    creation: Creation,
    import: Import,
    export: Export,
    /// Master Data to look up names in, such as those of datapoint types.
    vocabulary: Vec<PathBuf>,
    /// Why the last project could not be opened.
    problem: Option<String>,
    closing: Option<Closing>,
    /// What is to be closed once the user has agreed to interrupt what
    /// runs.
    interrupting: Option<Closing>,
    /// The user has decided, so the window closes the next time.
    may_quit: bool,
}

impl App {
    /// `system_language` is used until the user chooses one.
    pub fn new(context: &Context, storage: Option<&dyn Storage>, system_language: Language) -> Self {
        let settings =
            Settings::from_storage(storage.and_then(|storage| get_value(storage, SETTINGS)), system_language);
        set_language(settings.language());
        set_expert_mode(settings.is_expert());
        theme::install(context, settings.colour());

        Self {
            settings,
            page: Page::Home,
            projects: Vec::new(),
            recent: storage.and_then(|storage| get_value(storage, RECENT_PROJECTS)).unwrap_or_default(),
            interfaces: Interfaces::default(),
            monitor: Monitor::default(),
            monitor_panes: storage
                .and_then(|storage| get_value(storage, MONITOR_PANES))
                .and_then(MonitorPanes::from_arrangement)
                .unwrap_or_default(),
            picker: FilePicker::default(),
            creation: Creation::default(),
            import: Import::default(),
            export: Export::default(),
            vocabulary: Vec::new(),
            problem: None,
            closing: None,
            interrupting: None,
            may_quit: false,
        }
    }

    /// Look for interfaces from now on, and show what is found at once.
    pub fn search_interfaces(&mut self, context: &Context) {
        self.interfaces.start(context);
    }

    /// Give the interface back that the monitor listens to, before the program
    /// ends.
    pub fn end_monitor(&mut self) {
        self.monitor = Monitor::default();
    }

    #[cfg(test)]
    pub fn monitor_mut(&mut self) -> &mut Monitor {
        &mut self.monitor
    }

    /// Open `page` in the tab of the monitor, as what leads to it does.
    #[cfg(test)]
    pub fn open_monitor_page(&mut self, page: crate::monitor::Page) {
        self.monitor_panes.open(page);
    }

    #[cfg(test)]
    pub fn save_shown_telegrams(&mut self, file: &Path, format: zweidraehte_editor::monitor::CaptureFormat) {
        self.monitor.save_shown(self.monitor_panes.first_view(), file, format);
    }

    /// Have found `interfaces`, as if by a search.
    #[cfg(test)]
    pub fn find(&mut self, interfaces: Vec<zweidraehte_client::FoundInterface>) {
        self.interfaces.take(interfaces);
    }

    #[cfg(test)]
    pub fn interfaces_mut(&mut self) -> &mut Interfaces {
        &mut self.interfaces
    }

    /// Know the names in `documents`, such as those of datapoint types, in
    /// every project opened from now on, besides those of its own packages.
    pub fn look_up_names_in(&mut self, documents: Vec<PathBuf>) {
        self.vocabulary = documents;
    }

    pub fn save(&self, storage: &mut dyn Storage) {
        set_value(storage, RECENT_PROJECTS, &self.recent);
        set_value(storage, SETTINGS, self.settings.chosen());
        set_value(storage, MONITOR_PANES, &self.monitor_panes.arrangement());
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
                self.problem = Some((texts().cannot_open)(&path.display().to_string(), &error_message(&error)));
                return;
            }
        };

        self.recent.remember(RecentProject { devices: editor.project().devices.len(), path });
        let settings = SessionSettings { vocabulary: self.vocabulary.clone(), ..SessionSettings::default() };
        let mut session = Session::new(editor, settings);
        session.record_traffic(self.monitor.own_traffic());
        self.projects.push(Workspace::new(session));
        self.page = Page::Project(self.projects.len() - 1);
    }

    /// Why the last project could not be opened.
    #[cfg(test)]
    pub fn problem(&self) -> Option<&str> {
        self.problem.as_deref()
    }

    /// The project opened last.
    #[cfg(test)]
    pub fn workspace_mut(&mut self) -> &mut Workspace {
        self.projects.last_mut().expect("a project is open")
    }

    /// Ask about an import of `file`, as after it was picked.
    #[cfg(test)]
    pub fn import(&mut self, file: PathBuf) {
        self.import.ask(file);
    }

    #[cfg(test)]
    pub fn creation_mut(&mut self) -> &mut Creation {
        &mut self.creation
    }

    #[cfg(test)]
    pub fn import_mut(&mut self) -> &mut Import {
        &mut self.import
    }

    #[cfg(test)]
    pub fn session_mut(&mut self) -> &mut Session {
        self.workspace_mut().session_mut()
    }

    #[cfg(test)]
    pub fn editor_mut(&mut self) -> &mut ProjectEditor {
        self.session_mut().editor_mut()
    }

    /// Close a project, or ask what becomes of its edits first.
    fn ask_to_close(&mut self, index: usize) {
        if !self.interrupted_by(Closing::Project(index)).is_empty() {
            self.page = Page::Project(index);
            self.interrupting = Some(Closing::Project(index));
        } else {
            self.ask_about_edits(Closing::Project(index));
        }
    }

    /// The question that comes second, where there is one.
    fn ask_about_edits(&mut self, closing: Closing) {
        match closing {
            Closing::Project(index) if !self.projects[index].has_unsaved_edits() => self.close(index),
            Closing::Project(index) => {
                self.page = Page::Project(index);
                self.closing = Some(closing);
            }
            Closing::Window => self.closing = Some(closing),
        }
    }

    /// What would be interrupted by closing `closing`, each with what comes of
    /// it. All of it runs on threads of this program, which end with it.
    fn interrupted_by(&self, closing: Closing) -> Vec<&'static str> {
        let has_operation = match closing {
            Closing::Project(index) => self.projects[index].has_running_operation(),
            Closing::Window => self.projects.iter().any(Workspace::has_running_operation),
        };
        // Neither of these belongs to a tab.
        let is_window = matches!(closing, Closing::Window);

        [
            (has_operation, texts().interrupts_operation),
            (is_window && self.import.is_running(), texts().interrupts_import),
            (is_window && self.export.is_running(), texts().interrupts_export),
        ]
        .into_iter()
        .filter_map(|(is_running, text)| is_running.then_some(text))
        .collect()
    }

    /// Ask before something is left unfinished.
    fn show_running_question(&mut self, ui: &Ui) {
        let Some(closing) = self.interrupting else { return };

        // It can come to its end while the question is open. There is a report
        // to read then, so the window does not close by itself.
        let interrupted = self.interrupted_by(closing);
        if interrupted.is_empty() {
            self.interrupting = None;
            return;
        }

        let reason = |text: &str| Reason { text: text.to_owned(), list: Vec::new() };
        let question = Question {
            title: texts().still_running.to_owned(),
            reasons: interrupted.into_iter().map(reason).collect(),
            yes: texts().close_anyway,
        };
        let Some(answer) = dialog::ask(ui, &question) else { return };
        self.interrupting = None;
        if !answer {
            return;
        }

        if matches!(closing, Closing::Window) && !self.projects.iter().any(Workspace::has_unsaved_edits) {
            self.may_quit = true;
            ui.ctx().send_viewport_cmd(ViewportCommand::Close);
        } else {
            self.ask_about_edits(closing);
        }
    }

    /// Hold the window open while a project has unsaved edits or something
    /// runs, and ask.
    fn guard_window(&mut self, context: &Context) {
        let is_closing = context.input(|input| input.viewport().close_requested());

        if !is_closing || self.may_quit {
            return;
        }

        if !self.interrupted_by(Closing::Window).is_empty() {
            context.send_viewport_cmd(ViewportCommand::CancelClose);
            self.closing = None;
            self.interrupting = Some(Closing::Window);
        } else if self.projects.iter().any(Workspace::has_unsaved_edits) {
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

        let title = (texts().save_edits_in)(&names.join(", "));
        let heading = Heading { id: "closing", icon: icons::SAVE, title: &title, width: dialog::WIDTH };
        let choices = [Choice::new(texts().save, Answer::Save), Choice::new(texts().do_not_save, Answer::Drop)];
        let answer = dialog::show(ui, &heading, &choices, Answer::Cancel, |ui| {
            ui.label(texts().edits_are_lost);
        });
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
        let dialog = AsyncFileDialog::new()
            .set_title(texts().open_project)
            .add_filter(texts().project_files, &["knx"])
            .pick_file();

        self.picker.show(context, Purpose::Open, dialog);
    }

    fn pick_import(&mut self, context: &Context) {
        let dialog = AsyncFileDialog::new()
            .set_title(texts().import_ets_project)
            .add_filter(texts().ets_project_files, &["knxproj"])
            .pick_file();

        self.picker.show(context, Purpose::Import, dialog);
    }

    fn pick_folder(&mut self, context: &Context, purpose: Purpose) {
        let dialog = AsyncFileDialog::new().set_title(texts().choose_folder).pick_folder();

        self.picker.show(context, purpose, dialog);
    }

    fn do_for_export(&mut self, context: &Context, action: ExportAction) {
        match action {
            ExportAction::PickFile(file) => {
                let dialog = AsyncFileDialog::new()
                    .set_title(texts().export_ets_project)
                    .add_filter(texts().ets_project_files, &["knxproj"])
                    .set_directory(file.parent().unwrap_or(&file))
                    .set_file_name(file.file_name().unwrap_or_default().to_string_lossy());

                self.picker.show(context, Purpose::ExportTo, dialog.save_file());
            }
            ExportAction::PickKey => {
                let dialog = AsyncFileDialog::new().set_title(texts().choose_key).add_filter("XML", &["xml"]);

                self.picker.show(context, Purpose::ConverterKey, dialog.pick_file());
            }
            ExportAction::Save { project, key } => {
                self.settings.set_converter_key(key);

                // The file is made of the project on disk. One that cannot be
                // saved asks something or says why, and that comes first.
                let open = self.projects.iter_mut().find(|open| open.session().editor().path() == project);
                if open.is_some_and(|open| !open.has_unsaved_edits() || open.save()) {
                    self.export.start(context);
                } else {
                    self.export.cancel();
                }
            }
        }
    }

    /// Open `path`, a project of its own or one of ETS.
    fn take(&mut self, path: &Path) {
        if has_ending(path, "knxproj") { self.import.ask(path.to_path_buf()) } else { self.open(path) }
    }

    fn take_files(&mut self, context: &Context) {
        if let Some((purpose, files)) = self.picker.take() {
            for path in files {
                match purpose {
                    Purpose::Open => self.take(&path),
                    Purpose::Import => self.import.ask(path),
                    Purpose::ImportInto => self.import.set_folder(&path),
                    Purpose::CreateIn => self.creation.set_folder(&path),
                    Purpose::ExportTo => self.export.set_file(&path),
                    Purpose::ConverterKey => self.export.set_key(&path),
                }
            }
        }

        // Products go into the project that is in front.
        let dropped = context.input(|input| input.raw.dropped_files.clone());
        let (products, projects): (Vec<_>, Vec<_>) =
            dropped.iter().map(|file| file.path().to_path_buf()).partition(|path| has_ending(path, "knxprod"));

        match self.page {
            _ if products.is_empty() => {}
            Page::Project(index) => self.projects[index].import_products(products),
            _ => self.problem = Some(texts().open_project_first.to_owned()),
        }
        for path in projects {
            self.take(&path);
        }
    }

    // ================================================================================
    // Drawing
    // ================================================================================

    pub fn show(&mut self, ui: &mut Ui) {
        self.take_files(&ui.ctx().clone());
        self.interfaces.poll();
        self.guard_window(&ui.ctx().clone());
        for project in &mut self.projects {
            project.poll_operations(ui.ctx());
            project.share_interface(&mut self.monitor, ui.ctx());
        }
        if !self.projects.iter().any(Workspace::needs_interface) {
            self.monitor.resume(ui.ctx());
        }
        let projects = &self.projects;
        self.monitor.follow_operations(|found| projects.iter().any(|project| project.may_operate_through(found)));
        self.show_running_question(ui);
        self.show_closing_question(ui);
        self.monitor.poll();
        for address in self.monitor.take_changed() {
            for project in &mut self.projects {
                project.forget_readings(address);
            }
        }
        if let Some(page) = self.monitor.take_wanted() {
            // It opens where it was asked for.
            match self.page {
                Page::Project(index) => self.projects[index].open_page(page),
                _ => {
                    self.monitor_panes.open(page);
                    self.page = Page::Monitor;
                }
            }
        }

        let palette = Palette::from_ui(ui);
        let bar = Frame::new().fill(palette.title).inner_margin(Margin { left: 8, right: 8, top: 6, bottom: 0 });
        Panel::top("projects")
            .exact_size(BAR_HEIGHT)
            .show_separator_line(false)
            .frame(bar)
            .show(ui, |ui| self.show_bar(ui));

        self.show_problem(ui);
        match self.creation.show(ui) {
            Some(CreationAction::PickFolder) => self.pick_folder(&ui.ctx().clone(), Purpose::CreateIn),
            Some(CreationAction::Open(path)) => self.open(&path),
            None => {}
        }
        match self.import.show(ui) {
            Some(ImportAction::PickFolder) => self.pick_folder(&ui.ctx().clone(), Purpose::ImportInto),
            Some(ImportAction::Open(path)) => self.open(&path),
            None => {}
        }

        if let Some(action) = self.export.show(ui) {
            self.do_for_export(&ui.ctx().clone(), action);
        }

        let in_front = match self.page {
            Page::Project(index) => Some(self.projects[index].session().editor().path()),
            _ => None,
        };
        self.monitor.know(self.projects.iter().map(Workspace::session), in_front);

        match self.page {
            Page::Home => match home::show(ui, &self.recent) {
                Some(HomeAction::Create) => {
                    // Without a project opened before, the home of the user is
                    // as good a proposal as any.
                    let folder = self.recent.folder().map(Path::to_path_buf).or_else(std::env::home_dir);
                    self.creation.ask(folder.unwrap_or_default());
                }
                Some(HomeAction::Pick) => self.pick_project(&ui.ctx().clone()),
                Some(HomeAction::Import) => self.pick_import(&ui.ctx().clone()),
                Some(HomeAction::Open(path)) => self.open(&path),
                Some(HomeAction::Forget(path)) => self.recent.forget(&path),
                None => {}
            },

            Page::Settings => self.settings.show(ui),

            Page::Monitor => {
                let found = CentralPanel::default()
                    .frame(Frame::new())
                    .show(ui, |ui| self.monitor_panes.show(ui, &mut self.monitor, &mut self.interfaces))
                    .inner;
                let project = self.monitor.project();
                let project = self.projects.iter().position(|open| Some(open.session().editor().path()) == project);

                if let Some((item, index)) = found.zip(project) {
                    self.projects[index].show_item(item);
                    self.page = Page::Project(index);
                    ui.ctx().request_repaint();
                }
                self.exchange_keyring(ui, project);
            }

            // Each project has scroll positions and pane sizes of its own.
            Page::Project(index) => {
                let project = &mut self.projects[index];
                let name = project.session().editor().path().to_path_buf();

                ui.push_id(&name, |ui| project.show(ui, &mut self.interfaces, &mut self.monitor));
                if project.take_export_request() {
                    let has_unsaved_edits = project.has_unsaved_edits();
                    self.export.ask(&name, self.settings.converter_key(), has_unsaved_edits);
                    ui.ctx().request_repaint();
                }
            }
        }
        self.monitor.show_dialog(ui, &mut self.interfaces);
    }

    /// Import or export the keys of a project from the page for the keys. The
    /// project does it, as it does from its own page. `shown` is the one whose
    /// keys are there.
    fn exchange_keyring(&mut self, ui: &Ui, shown: Option<usize>) {
        if let Some(does) = self.monitor.take_keyring_use()
            && let Some(index) = shown
            && let Some(problem) = self.projects[index].pick_keyring(ui, does)
        {
            self.monitor.tell_of_keyring(problem);
        }

        // One dialog at a time. The names may be from another project by the
        // time that the file is chosen.
        if !self.monitor.has_dialog()
            && let Some(done) = self.projects.iter_mut().find_map(|project| project.exchange_keyring(ui))
        {
            self.monitor.tell_of_keyring(done);
            ui.ctx().request_repaint();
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
            ui.spacing_mut().item_spacing.x = TAB_GAP;

            if window_tab(ui, self.page == Page::Settings, icons::SETTINGS, texts().settings, TabKind::Page).is_some() {
                self.page = Page::Settings;
            }
            // It goes on in the background, which is to be seen from anywhere.
            let icon = if self.monitor.is_running() { icons::RUNNING } else { icons::MONITOR.glyph };
            if window_tab(ui, self.page == Page::Monitor, icon, texts().monitor, TabKind::Page).is_some() {
                self.page = Page::Monitor;
            }

            ui.with_layout(Layout::left_to_right(Align::Max), |ui| {
                show_name(ui);

                if window_tab(ui, self.page == Page::Home, icons::HOME, texts().projects, TabKind::Page).is_some() {
                    self.page = Page::Home;
                }

                // Many projects share what is left of the bar. It ends before
                // the tabs at the right, which stay in reach in any case.
                //
                // TODO: Scroll the tabs once they are at their narrowest and
                // still too many. Until then the start page leads to those
                // that are cut off.
                let left = ui.available_rect_before_wrap();
                ui.set_clip_rect(left.intersect(ui.clip_rect()));
                let count = self.projects.len().max(1) as f32;
                let width = ((left.width() + TAB_GAP) / count - TAB_GAP).floor().clamp(NARROWEST_TAB, WIDEST_TAB);

                let mut to_close = None;
                for (index, project) in self.projects.iter().enumerate() {
                    let name = project_name(project.session().editor().path());
                    let is_active = self.page == Page::Project(index);
                    let summary = if project.waits_for_answer() {
                        texts().waits_for_answer.to_owned()
                    } else if project.has_unsaved_edits() {
                        format!("{} · {}", texts().unsaved_edits, project.summary())
                    } else {
                        project.summary()
                    };

                    match window_tab(ui, is_active, icons::PROJECT.glyph, &name, TabKind::Project { summary, width }) {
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
}

fn has_ending(path: &Path, ending: &str) -> bool {
    path.extension().is_some_and(|end| end.eq_ignore_ascii_case(ending))
}

/// The mark and the name of the program. The weight sets the two words of the
/// name apart.
fn show_name(ui: &mut Ui) {
    const GAP: f32 = 10.0;
    const FONT_SIZE: f32 = 18.0;

    let palette = Palette::from_ui(ui);
    let words = [("zwei", FontId::new(FONT_SIZE, bold_family())), ("draehte", FontId::proportional(FONT_SIZE))]
        .map(|(word, font)| ui.painter().layout_no_wrap(word.to_owned(), font, palette.on_title));
    let words_width: f32 = words.iter().map(|word| word.size().x).sum();

    let width = logo::SIZE.x + GAP + words_width + GAP;
    let (area, _) = ui.allocate_exact_size(vec2(width, 40.0), Sense::hover());
    let mark = Rect::from_center_size(area.left_center() + vec2(logo::SIZE.x / 2.0, 0.0), logo::SIZE);
    logo::paint(ui.painter(), mark, palette.on_title);

    let mut x = mark.right() + GAP;
    for word in words {
        let size = word.size();
        ui.painter().galley(pos2(x, area.center().y - size.y / 2.0), word, palette.on_title);
        x += size.x;
    }
}

/// What lies between two tabs. The bar shows through and sets them apart.
const TAB_GAP: f32 = 6.0;

/// How wide the tab of a project is where there is room.
const WIDEST_TAB: f32 = 230.0;
/// Room for the button that closes it and the beginning of its name.
const NARROWEST_TAB: f32 = 80.0;
/// A tab narrower than this leaves its icon out in favour of its name.
const NARROWEST_WITH_ICON: f32 = 150.0;

enum TabKind {
    /// A page that is always there, in a tab as wide as its name.
    Page,
    /// A project can be closed. Its tab says below its name what it shows.
    Project { summary: String, width: f32 },
}

enum TabClick {
    Show,
    Close,
}

/// A tab in the bar at the top of the window.
fn window_tab(ui: &mut Ui, is_active: bool, icon: &str, name: &str, kind: TabKind) -> Option<TabClick> {
    let palette = Palette::from_ui(ui);
    let name_width =
        || ui.painter().layout_no_wrap(name.to_owned(), FontId::new(13.0, bold_family()), palette.text).size().x;
    // Projects have names of any length. The other tabs are as wide as
    // their name, with room for the icon and the margins.
    let (width, summary) = match kind {
        TabKind::Page => (name_width() + 52.0, None),
        TabKind::Project { summary, width } => (width, Some(summary)),
    };
    let has_icon = summary.is_none() || width >= NARROWEST_WITH_ICON;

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
    let is_closed = draw_on(ui, builder.layout(Layout::right_to_left(Align::Center)), |ui| {
        ui.spacing_mut().item_spacing = vec2(8.0, 0.0);
        ui.visuals_mut().widgets.inactive.fg_stroke.color = text;
        let is_closed =
            summary.is_some() && icon_button(ui, true, icons::CLOSE, &(texts().close_named)(name)).clicked();

        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            if has_icon {
                let colour = if is_active { palette.accent } else { palette.on_title };
                ui.label(RichText::new(icon).size(18.0).color(colour));
            }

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
    });

    if is_closed {
        Some(TabClick::Close)
    } else if response.clicked() {
        Some(TabClick::Show)
    } else {
        None
    }
}
