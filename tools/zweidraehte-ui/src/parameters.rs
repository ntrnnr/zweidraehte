//! The parameters of a device: the pages of its product as a tree, and the
//! controls of one page beside it.
//!
//! What there is to set comes from the product, and depends on what is set
//! already. A control therefore only says what the user wants, and the page
//! is made anew once the project has taken it.

use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use eframe::egui::containers::menu::{MenuButton, menu_style};
use eframe::egui::epaint::RectShape;
use eframe::egui::{
    Align, Button, CentralPanel, ColorImage, ComboBox, Frame, Grid, Key, Label, Layout, Margin, Panel, Popup,
    PopupAnchor, PopupKind, Rect, RichText, ScrollArea, SetOpenCommand, Shape, StrokeKind, TextEdit, TextWrapMode,
    TextureHandle, TextureOptions, Ui, Widget, WidgetInfo, accesskit, vec2,
};
use image::ImageReader;
use zweidraehte_editor::{DeviceLoad, ProductEditor, Session};
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_ets_files::runtime::presentation::{
    ContentItem, FormNode, FormPresentation, NodeType, ParameterTable, ParameterTableCell, WidgetType,
};
use zweidraehte_project::ProjectDeviceId;

use crate::highlight::{bar_label, highlights_changes, show_switch};
use crate::icons;
use crate::language::texts;
use crate::properties::Change;
use crate::theme::{Palette, strong};
use crate::tree::{Node, TreeState};
use crate::widgets::name_button;

/// What the user did in the parameters.
#[derive(Debug)]
pub enum ParameterAction {
    /// Set a parameter, or a line that says why the text typed is no value.
    Edit(Result<Change, String>),
    /// Load the product once more.
    TryAgain,
}

enum State {
    Loading,
    Failed(String),
    Ready,
}

/// A value being typed. It becomes an edit when its field loses the focus,
/// since every edit goes through the whole project and is a step to undo.
struct Typed {
    id: String,
    name: String,
    text: String,
    widget: WidgetType,
}

pub struct ParameterView {
    device: ProjectDeviceId,
    state: State,

    nodes: Vec<Node<String>>,
    /// What the product knows the nodes as.
    kinds: HashMap<String, NodeType>,
    tree: TreeState<String>,
    page: Option<String>,
    content: Vec<ContentItem>,
    /// It takes a look at every page, so it waits until it is needed.
    pages: Option<Pages>,
    /// Whether the nodes have their marks.
    is_marked: bool,
    search: Search,

    typed: Option<Typed>,
    /// The pictures of the product seen so far; `None` for one that cannot
    /// be drawn.
    pictures: HashMap<String, Option<TextureHandle>>,
}

/// What is on the pages of a device, by the key of the page.
struct Pages {
    /// The parameters that are not at their default and can be reset.
    changed: HashMap<String, Vec<String>>,
    /// All of them with their names, which are in lower case.
    names: HashMap<String, Vec<(String, String)>>,
}

/// A search for parameters by their names and those of their pages.
#[derive(Default)]
struct Search {
    text: String,
    /// `None` where the text or the pages changed since.
    found: Option<Found>,
    /// Which nodes are open among those found.
    tree: TreeState<String>,
    /// Whether to scroll to the first parameter found on the page.
    reveals: bool,
    /// Where that parameter was drawn.
    first_at: Option<Rect>,
}

/// The pages with something that was searched for and what they are in, and
/// the parameters.
#[derive(Default)]
struct Found {
    nodes: Vec<Node<String>>,
    parameters: HashSet<String>,
}

const TREE_WIDTH: f32 = 230.0;
/// How much of a page the names of the parameters take.
const NAME_SHARE: f32 = 0.45;
const FIELD_WIDTH: f32 = 260.0;
const NUMBER_WIDTH: f32 = 100.0;

impl ParameterView {
    pub fn new(session: &Session, device: &ProjectDeviceId) -> Self {
        let mut view = Self {
            device: device.clone(),
            state: match session.device_load(device) {
                DeviceLoad::Open => State::Ready,
                DeviceLoad::Failed(reason) => State::Failed(reason.to_owned()),
                _ => State::Loading,
            },
            nodes: Vec::new(),
            kinds: HashMap::new(),
            tree: TreeState::default(),
            page: None,
            content: Vec::new(),
            pages: None,
            is_marked: false,
            search: Search::default(),
            typed: None,
            pictures: HashMap::new(),
        };

        if let Some(product) = session.editor().device(device) {
            let form = FormPresentation::new(&product.view().device);
            view.nodes = form.tree().into_iter().map(|node| take_node(node, &mut view.kinds)).collect();

            if let Some(first) = view.nodes.iter().find_map(|node| view.first_page(node)) {
                view.go_to(product, first);
            }
        }

        view
    }

    /// Show the page that `other` does, which was made before the project
    /// changed.
    pub fn look_like(&mut self, other: Self, session: &Session) {
        if self.device != other.device {
            return;
        }

        self.typed = other.typed;
        self.pictures = other.pictures;
        self.search = Search { found: None, ..other.search };

        let Some(product) = session.editor().device(&self.device) else { return };
        if self.nodes.is_empty() || other.nodes.is_empty() {
            return;
        }

        self.tree = other.tree;
        if let Some(page) = other.page.filter(|page| self.kinds.contains_key(page)) {
            self.show_page(product, page);
        }
    }

    /// The first page in `node`, which is the node itself unless it only
    /// holds other pages.
    fn first_page(&self, node: &Node<String>) -> Option<String> {
        match self.kinds.get(&node.key)? {
            NodeType::DeviceSettings | NodeType::Channel(_) => {
                node.children.iter().find_map(|child| self.first_page(child))
            }
            NodeType::ParameterBlock { .. } | NodeType::ModuleInstance { .. } => Some(node.key.clone()),
        }
    }

    fn go_to(&mut self, product: &ProductEditor, page: String) {
        self.tree.reveal(&self.nodes, &page);
        self.show_page(product, page);
    }

    fn show_page(&mut self, product: &ProductEditor, page: String) {
        if let Some(kind) = self.kinds.get(&page) {
            self.content = FormPresentation::new(&product.view().device).page(kind);
            self.page = Some(page);
        }
    }

    // ================================================================================
    // What differs from the defaults
    // ================================================================================

    fn pages(&mut self, product: &ProductEditor) -> &Pages {
        self.pages.get_or_insert_with(|| {
            let mut form = FormPresentation::new(&product.view().device);
            let mut pages = Pages { changed: HashMap::new(), names: HashMap::new() };

            for (page, kind) in &self.kinds {
                let content = form.page(kind);
                pages.changed.insert(page.clone(), changed_in(&content));
                pages.names.insert(page.clone(), names_in(&content));
            }

            pages
        })
    }

    fn changed(&mut self, product: &ProductEditor) -> &HashMap<String, Vec<String>> {
        &self.pages(product).changed
    }

    /// The changed parameters of `node` and everything in it, in the order of
    /// the pages. One can be on several of them.
    fn changed_below(&mut self, product: &ProductEditor, node: &Node<String>) -> Vec<String> {
        let mut ids = self.changed(product).get(&node.key).cloned().unwrap_or_default();
        for child in &node.children {
            ids.extend(self.changed_below(product, child));
        }

        let mut seen = HashSet::new();
        ids.retain(|id| seen.insert(id.clone()));
        ids
    }

    fn changed_in_device(&mut self, product: &ProductEditor) -> Vec<String> {
        let nodes = std::mem::take(&mut self.nodes);
        let whole = Node::new(String::new(), icons::PARAMETER_GROUP, "").with_children(nodes);
        let ids = self.changed_below(product, &whole);
        self.nodes = whole.children;

        ids
    }

    /// Mark the pages with changed parameters and what they are in, or none.
    fn mark(&mut self, product: &ProductEditor, is_on: bool) {
        fn mark(nodes: &mut [Node<String>], changed: &HashMap<String, Vec<String>>) -> bool {
            let mut any = false;
            for node in nodes {
                let is_below = mark(&mut node.children, changed);
                node.is_marked = is_below || changed.get(&node.key).is_some_and(|ids| !ids.is_empty());
                any |= node.is_marked;
            }

            any
        }

        if self.is_marked == is_on {
            return;
        }

        self.is_marked = is_on;
        let mut nodes = std::mem::take(&mut self.nodes);
        if is_on {
            mark(&mut nodes, self.changed(product));
        } else {
            mark(&mut nodes, &HashMap::new());
        }
        self.nodes = nodes;
        // What was found has the marks as well.
        self.search.found = None;
    }

    fn reset(&mut self, ids: Vec<String>, name: &str) -> ParameterAction {
        // What is being typed there is not wanted any more.
        self.typed.take_if(|typed| ids.contains(&typed.id));

        ParameterAction::Edit(Ok(Change::ResetParameters { ids, name: clean(name) }))
    }

    // ================================================================================
    // Finding parameters
    // ================================================================================

    /// Look for the text that was typed. Every word has to be in the name of
    /// the parameter, or in the names of the pages it is on.
    fn find(&mut self, product: &ProductEditor) {
        let text = self.search.text.to_lowercase();
        let words: Vec<&str> = text.split_whitespace().collect();
        if words.is_empty() {
            self.search.found = None;
            return;
        }
        if self.search.found.is_some() {
            return;
        }

        let nodes = std::mem::take(&mut self.nodes);
        let mut found = Found::default();
        let names = &self.pages(product).names;
        found.nodes = nodes.iter().filter_map(|node| find_in(node, "", &words, names, &mut found.parameters)).collect();
        self.nodes = nodes;

        self.search.found = Some(found);
    }

    /// After typing: open what was found, and go to the first page with a
    /// parameter that was, unless this is one.
    fn follow_search(&mut self, product: &ProductEditor) {
        fn pages_of<'a>(nodes: &'a [Node<String>], pages: &mut Vec<&'a Node<String>>) {
            for node in nodes {
                pages.push(node);
                pages_of(&node.children, pages);
            }
        }

        self.search.reveals = true;
        self.find(product);

        let Some(found) = &self.search.found else {
            // Back to the whole tree, with the page in sight.
            if let Some(page) = self.page.clone() {
                self.tree.reveal(&self.nodes, &page);
            }
            return;
        };
        let mut nodes = Vec::new();
        pages_of(&found.nodes, &mut nodes);

        let names = self.pages.as_ref().map(|pages| &pages.names);
        let has_parameter = |page: &String| {
            let on_page = names.and_then(|names| names.get(page)).into_iter().flatten();
            on_page.into_iter().any(|(id, _)| found.parameters.contains(id))
        };

        for node in nodes.iter().filter(|node| node.count.is_some()) {
            self.search.tree.set_open(node.key.clone(), true);
        }

        // Where only pages were found, any of them will do.
        let is_wanted = |node: &&Node<String>| {
            if found.parameters.is_empty() { node.children.is_empty() } else { has_parameter(&node.key) }
        };
        let is_here = nodes.iter().copied().filter(is_wanted).any(|node| Some(&node.key) == self.page.as_ref());
        let first = nodes.iter().copied().find(is_wanted);
        let page = first.and_then(|node| self.first_page(node));
        if let Some(page) = page.filter(|_| !is_here) {
            self.go_to(product, page);
        }
    }

    pub fn is_typing(&self) -> bool {
        self.typed.is_some()
    }

    /// What is typed and not yet an edit, before anything that leaves the
    /// field or needs the whole project.
    pub fn take(&mut self) -> Option<Result<Change, String>> {
        let Typed { id, name, text, widget } = self.typed.take()?;

        let value = read(&name, &text, &widget)?;

        Some(value.map(|value| Change::Parameter { id, name, value }))
    }

    // ================================================================================
    // Drawing
    // ================================================================================

    /// The bar above the pages: the device, whether changed parameters are
    /// highlighted, and a menu that resets many at once.
    pub fn show_bar(&mut self, ui: &mut Ui, session: &Session, title: &str) -> Vec<ParameterAction> {
        let mut actions = Vec::new();

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if let Some(product) = session.editor().device(&self.device).filter(|_| self.page.is_some()) {
                let label = bar_label(ui, icons::RESET, texts().default_values);
                let button = Button::new(label).frame_when_inactive(false);
                let (response, _) = MenuButton::from_button(button).ui(ui, |ui| {
                    let page = self.page.clone().unwrap_or_default();
                    let on_page = self.changed(product).get(&page).cloned().unwrap_or_default();
                    let name = find_node(&self.nodes, &page).map(|node| node.label.clone()).unwrap_or_default();
                    let everywhere = self.changed_in_device(product);

                    if reset_button(ui, (texts().reset_page)(on_page.len()), !on_page.is_empty()) {
                        actions.push(self.reset(on_page, &name));
                    }
                    if reset_button(ui, (texts().reset_all)(everywhere.len()), !everywhere.is_empty()) {
                        actions.push(self.reset(everywhere, ""));
                    }
                });
                name_button(response, texts().reset_to_default);

                show_switch(ui);
            }

            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.add(Label::new(strong(title)).truncate());
            });
        });

        actions
    }

    pub fn show(&mut self, ui: &mut Ui, session: &Session) -> Vec<ParameterAction> {
        let mut actions = Vec::new();

        let product = match (&self.state, session.editor().device(&self.device)) {
            (State::Ready, Some(product)) => product,
            (State::Failed(reason), _) => {
                Frame::new().inner_margin(16).show(ui, |ui| {
                    ui.label(strong(texts().product_not_loaded));
                    ui.add(Label::new(reason).wrap());
                    ui.add_space(8.0);

                    if ui.button(format!("{}  {}", icons::RELOAD, texts().try_again)).clicked() {
                        actions.push(ParameterAction::TryAgain);
                    }
                });
                return actions;
            }
            _ => {
                ui.centered_and_justified(|ui| ui.weak(texts().loading_product));
                return actions;
            }
        };

        let Some(page) = self.page.clone() else {
            ui.centered_and_justified(|ui| ui.weak(texts().no_pages));
            return actions;
        };

        self.mark(product, highlights_changes(ui));

        let palette = Palette::from_ui(ui);
        let widest = ui.available_width() / 2.0;
        let chosen = Panel::left(ui.scope_id().with("pages"))
            .default_size(TREE_WIDTH.min(widest))
            .size_range(100.0..=widest.max(100.0))
            .frame(Frame::new().fill(palette.panel))
            .show(ui, |ui| self.show_pages(ui, product, &page, &mut actions))
            .inner;

        // A node that only holds pages opens, and shows the first of them.
        if let Some(chosen) = chosen {
            actions.extend(self.take().map(ParameterAction::Edit));
            self.tree.set_open(chosen.clone(), true);
            self.search.tree.set_open(chosen.clone(), true);
            self.search.reveals = true;

            let node = find_node(&self.nodes, &chosen);
            if let Some(page) = node.and_then(|node| self.first_page(node)) {
                self.go_to(product, page);
            }
        }

        CentralPanel::default().frame(Frame::new().fill(palette.surface)).show(ui, |ui| {
            // Each page has a scroll position of its own.
            ScrollArea::vertical().id_salt(&self.page).auto_shrink(false).show(ui, |ui| {
                Frame::new().inner_margin(12).show(ui, |ui| {
                    ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
                    ui.set_width(ui.available_width());

                    let content = std::mem::take(&mut self.content);
                    for (index, item) in content.iter().enumerate() {
                        ui.push_id(index, |ui| self.show_item(ui, product, item, &mut actions));
                    }
                    self.content = content;

                    // The page scrolls, and not whatever the parameter is in: a
                    // table scrolls sideways, and would keep the wish to
                    // itself.
                    let first_at = self.search.first_at.take();
                    if let Some(area) = first_at.filter(|_| self.search.reveals) {
                        ui.scroll_to_rect(area, None);
                    }
                    self.search.reveals = false;
                });
            });
        });

        actions
    }

    fn show_pages(
        &mut self,
        ui: &mut Ui,
        product: &ProductEditor,
        page: &String,
        actions: &mut Vec<ParameterAction>,
    ) -> Option<String> {
        Frame::new().inner_margin(Margin::symmetric(6, 4)).show(ui, |ui| self.show_search(ui, product));
        self.find(product);

        // The menu needs the rest of the view, so the tree is taken out.
        let nodes = std::mem::take(&mut self.nodes);
        let found = self.search.found.take();
        let is_searching = found.is_some();
        let mut tree = std::mem::take(if is_searching { &mut self.search.tree } else { &mut self.tree });
        let shown = found.as_ref().map_or(&nodes, |found| &found.nodes);

        if shown.is_empty() {
            ui.weak(texts().nothing_found);
        }

        let chosen = tree.show_with(ui, shown, page, |response, node| {
            response.context_menu(|ui| {
                // All of the node, not only what was found in it.
                let ids = self.changed_below(product, find_node(&nodes, &node.key).unwrap_or(node));
                if reset_button(ui, (texts().reset_page)(ids.len()), !ids.is_empty()) {
                    actions.push(self.reset(ids, &node.label));
                }
            });
        });
        *if is_searching { &mut self.search.tree } else { &mut self.tree } = tree;
        self.search.found = found;
        self.nodes = nodes;

        chosen
    }

    fn show_search(&mut self, ui: &mut Ui, product: &ProductEditor) {
        // One line of the panel, or the tree would have no room below.
        let size = vec2(ui.available_width(), ui.spacing().interact_size.y);

        ui.allocate_ui_with_layout(size, Layout::right_to_left(Align::Center), |ui| {
            let is_searching = !self.search.text.is_empty();
            let is_cleared = is_searching && ui.button(icons::CLOSE).on_hover_text(texts().whole_tree).clicked();

            let hint = format!("{} {}", icons::SEARCH, texts().find_parameters);
            // The button above comes and goes, so the field needs a name of
            // its own to keep the focus.
            let field = TextEdit::singleline(&mut self.search.text).id_salt("search").hint_text(hint);
            let field = field.desired_width(f32::INFINITY).ui(ui);
            ui.ctx().accesskit_node_builder(field.id, |node| node.set_label(texts().find_parameters));

            let is_left = field.lost_focus() && ui.input(|input| input.key_pressed(Key::Escape));
            if is_cleared || is_left {
                self.search.text.clear();
            }

            if field.changed() || is_cleared || is_left {
                self.search.found = None;
                self.follow_search(product);
            }
        });
    }

    fn show_item(
        &mut self,
        ui: &mut Ui,
        product: &ProductEditor,
        item: &ContentItem,
        actions: &mut Vec<ParameterAction>,
    ) {
        let palette = Palette::from_ui(ui);

        match item {
            ContentItem::Parameter { param_id, text, suffix, widget, is_non_default } => {
                let control = Control {
                    id: param_id,
                    name: text,
                    widget,
                    suffix: suffix.as_deref(),
                    is_changed: *is_non_default,
                    is_cell: false,
                };
                // The highlight says it louder, and is no ground for coloured
                // text.
                let is_coloured = *is_non_default && !highlights_changes(ui);

                self.show_with_menu(ui, product, &control, actions, |view, ui, actions| {
                    in_two_columns(
                        ui,
                        |ui| {
                            let text = RichText::new(clean(text));
                            let text = if is_coloured { text.color(palette.accent) } else { text };
                            ui.add(Label::new(text).wrap());
                        },
                        |ui| view.show_control(ui, &control, actions),
                    );
                });
            }

            ContentItem::Separator { text, ui_hint } => {
                let text = clean(text.as_deref().unwrap_or_default());

                match ui_hint.as_deref() {
                    Some("HorizontalRuler") => {
                        ui.separator();
                    }
                    Some("Information") => {
                        Frame::new().fill(palette.stripe).inner_margin(Margin::symmetric(8, 6)).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_top(|ui| {
                                ui.colored_label(palette.accent, icons::INFORMATION);
                                ui.add(Label::new(text.trim()).wrap());
                            });
                        });
                    }
                    _ if text.trim().is_empty() => ui.add_space(10.0),
                    // One line is a heading, more of them are an explanation.
                    // Spaces in front are how products indent.
                    _ if text.trim_end().contains('\n') => {
                        ui.add(Label::new(text.trim_end()).wrap());
                    }
                    _ => {
                        ui.add_space(4.0);
                        ui.add(Label::new(strong(text.trim_end())).wrap());
                    }
                }
            }

            ContentItem::CommObject { name, function, dpt } => {
                ui.horizontal_wrapped(|ui| {
                    ui.label(icons::LINK.text(&palette, 15.0));
                    ui.label(clean(name));
                    ui.weak(clean(function));
                    ui.weak(dpt);
                });
            }

            ContentItem::Picture { ref_id, text, .. } => {
                let picture =
                    self.pictures.entry(ref_id.clone()).or_insert_with(|| load_picture(ui, product, ref_id)).clone();
                let text = clean(text.as_deref().unwrap_or_default());

                let show_picture = |ui: &mut Ui| {
                    if let Some(picture) = picture {
                        ui.add(eframe::egui::Image::new(&picture).max_width(ui.available_width()));
                    }
                };
                if text.trim().is_empty() {
                    show_picture(ui);
                } else {
                    in_two_columns(ui, |ui| _ = ui.add(Label::new(text).wrap()), show_picture);
                }
            }

            ContentItem::Table(table) => self.show_table(ui, product, table, actions),
        }
    }

    fn show_table(
        &mut self,
        ui: &mut Ui,
        product: &ProductEditor,
        table: &ParameterTable,
        actions: &mut Vec<ParameterAction>,
    ) {
        ScrollArea::horizontal().show(ui, |ui| {
            Grid::new("table").striped(true).spacing([16.0, 6.0]).show(ui, |ui| {
                ui.label(strong(clean(&table.corner_label)));
                for column in &table.columns {
                    ui.label(strong(clean(&column.text)));
                }
                ui.end_row();

                for row in &table.rows {
                    ui.label(clean(&row.text));

                    for (cell, column) in row.cells.iter().zip(&table.columns) {
                        match cell {
                            Some(ParameterTableCell::Parameter { param_id, suffix, widget, is_non_default }) => {
                                // A cell has no name but where it is.
                                let name = format!("{} {}", clean(&row.text), clean(&column.text));
                                let control = Control {
                                    id: param_id,
                                    name: name.trim(),
                                    widget,
                                    suffix: suffix.as_deref(),
                                    is_changed: *is_non_default,
                                    is_cell: true,
                                };

                                self.show_with_menu(ui, product, &control, actions, |view, ui, actions| {
                                    ui.horizontal(|ui| view.show_control(ui, &control, actions));
                                });
                            }
                            Some(ParameterTableCell::Text(text)) => _ = ui.label(clean(text)),
                            None => _ = ui.label(""),
                        }
                    }
                    ui.end_row();
                }
            });
        });
    }

    /// What `show` draws of a parameter, highlighted where that is wanted, and
    /// on the other mouse button a menu that gives the default back.
    fn show_with_menu(
        &mut self,
        ui: &mut Ui,
        product: &ProductEditor,
        control: &Control<'_>,
        actions: &mut Vec<ParameterAction>,
        show: impl FnOnce(&mut Self, &mut Ui, &mut Vec<ParameterAction>),
    ) {
        // How large the ground is shows only when the parameter is drawn.
        let ground = ui.painter().add(Shape::Noop);
        let mut area = ui.scope(|ui| show(self, ui, actions)).response.rect.expand2(vec2(6.0, 2.0));
        if !control.is_cell {
            area.max.x = area.max.x.max(ui.max_rect().right() + 6.0);
        }
        if control.is_changed && highlights_changes(ui) {
            ui.painter().set(ground, RectShape::filled(area, 3.0, Palette::from_ui(ui).highlight));
        }

        let is_found = self.search.found.as_ref().is_some_and(|found| found.parameters.contains(control.id));
        if is_found {
            ui.painter().rect_stroke(area, 3.0, (1.5, Palette::from_ui(ui).accent), StrokeKind::Inside);

            self.search.first_at.get_or_insert(area);
        }

        if matches!(control.widget, WidgetType::ReadOnly { .. }) {
            return;
        }

        // A field or a list would keep a click on it to itself, so this goes
        // by where the pointer is.
        let is_asked = ui.rect_contains_pointer(area) && ui.input(|input| input.pointer.secondary_clicked());
        let id = ui.scope_id().with(("reset", control.id));
        let menu = Popup::new(id, ui.ctx().clone(), PopupAnchor::PointerFixed, ui.layer_id())
            .kind(PopupKind::Menu)
            .layout(Layout::top_down_justified(Align::Min))
            .style(menu_style)
            .open_memory(is_asked.then_some(SetOpenCommand::Bool(true)));

        menu.show(|ui| {
            let default = product.view().device.parameter_description(control.id).and_then(|it| it.default);
            let Some(default) = default else {
                ui.weak(texts().not_known);
                return;
            };

            let unit = control.suffix.map(|suffix| format!(" {}", clean(suffix).trim())).unwrap_or_default();
            let label = (texts().reset_to)(&(shown_default(&default, control.widget) + &unit));
            if reset_button(ui, label, control.is_changed) {
                actions.push(self.reset(vec![control.id.to_owned()], control.name));
            }
        });
    }

    /// The control of one parameter with its unit.
    fn show_control(&mut self, ui: &mut Ui, control: &Control<'_>, actions: &mut Vec<ParameterAction>) {
        let Control { id, name, widget, suffix, .. } = control;
        let change = |value| Change::Parameter { id: (*id).to_owned(), name: clean(name), value };

        ui.push_id(id, |ui| {
            ui.horizontal(|ui| {
                match widget {
                    WidgetType::Dropdown { options, current_idx } => {
                        if let Some(value) = show_options(ui, name, options, *current_idx) {
                            actions.push(ParameterAction::Edit(Ok(change(ParameterValue::Integer(value)))));
                        }
                    }
                    WidgetType::ReadOnly { value } => _ = ui.weak(value),
                    WidgetType::Number { .. } | WidgetType::Float { .. } | WidgetType::Text { .. } => {
                        actions.extend(self.show_field(ui, control).map(ParameterAction::Edit));
                    }
                }

                if let Some(suffix) = suffix {
                    ui.weak(clean(suffix));
                }
            });
        });
    }

    fn show_field(&mut self, ui: &mut Ui, control: &Control<'_>) -> Option<Result<Change, String>> {
        let is_typed = self.typed.as_ref().is_some_and(|typed| typed.id == control.id);
        let mut text = match &self.typed {
            Some(typed) if is_typed => typed.text.clone(),
            _ => shown_value(control.widget),
        };

        let is_text = matches!(control.widget, WidgetType::Text { .. });
        let width = if is_text { FIELD_WIDTH } else { NUMBER_WIDTH };
        let field = TextEdit::singleline(&mut text).desired_width(width).margin(Margin::symmetric(8, 4)).ui(ui);
        let name = clean(control.name);
        ui.ctx().accesskit_node_builder(field.id, |node| node.set_label(name.as_str()));

        let field = match control.widget {
            WidgetType::Number { min: Some(min), max: Some(max), .. } => {
                field.on_hover_text((texts().between)(&min.to_string(), &max.to_string()))
            }
            WidgetType::Float { min, max, .. } => {
                field.on_hover_text((texts().between)(&min.to_string(), &max.to_string()))
            }
            _ => field,
        };

        if field.changed() {
            self.typed = Some(Typed { id: control.id.to_owned(), name, text, widget: control.widget.clone() });
            return None;
        }

        if field.lost_focus() && ui.input(|input| input.key_pressed(Key::Escape)) {
            self.typed = None;
        }

        // Not `lost_focus`: a page can go while its field has the focus, and
        // come back without it.
        let is_done = self.typed.as_ref().is_some_and(|typed| typed.id == control.id) && !field.has_focus();
        if is_done { self.take() } else { None }
    }
}

struct Control<'a> {
    id: &'a str,
    name: &'a str,
    widget: &'a WidgetType,
    suffix: Option<&'a str>,
    is_changed: bool,
    /// Whether it is one of many in a row of a table.
    is_cell: bool,
}

fn reset_button(ui: &mut Ui, label: String, is_enabled: bool) -> bool {
    let is_clicked = ui.add_enabled(is_enabled, Button::new(label).wrap_mode(TextWrapMode::Extend)).clicked();
    if is_clicked {
        ui.close();
    }

    is_clicked
}

/// The parameters of a page that are not at their default, but for those
/// that can only be looked at.
fn changed_in(content: &[ContentItem]) -> Vec<String> {
    let mut ids = Vec::new();
    let mut add = |id: &String, widget: &WidgetType, is_changed: bool| {
        if is_changed && !matches!(widget, WidgetType::ReadOnly { .. }) {
            ids.push(id.clone());
        }
    };

    for item in content {
        match item {
            ContentItem::Parameter { param_id, widget, is_non_default, .. } => add(param_id, widget, *is_non_default),
            ContentItem::Table(table) => {
                for cell in table.rows.iter().flat_map(|row| row.cells.iter().flatten()) {
                    if let ParameterTableCell::Parameter { param_id, widget, is_non_default, .. } = cell {
                        add(param_id, widget, *is_non_default);
                    }
                }
            }
            _ => {}
        }
    }

    ids
}

/// Every parameter of a page with its name in lower case. One in a table is
/// named by its row and its column.
fn names_in(content: &[ContentItem]) -> Vec<(String, String)> {
    let mut names = Vec::new();

    for item in content {
        match item {
            ContentItem::Parameter { param_id, text, .. } => names.push((param_id.clone(), text.to_lowercase())),
            ContentItem::Table(table) => {
                for row in &table.rows {
                    for (cell, column) in row.cells.iter().zip(&table.columns) {
                        if let Some(ParameterTableCell::Parameter { param_id, .. }) = cell {
                            let name = format!("{} {}", row.text, column.text);
                            names.push((param_id.clone(), name.to_lowercase()));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    names
}

/// What is left of `node` when only things with all of `words` are kept, and
/// `None` for nothing. The names of what a thing is in, which are in `above`,
/// count as well, but it has to add at least one of the words itself. The
/// parameters go into `parameters`, and are counted on the nodes.
fn find_in(
    node: &Node<String>,
    above: &str,
    words: &[&str],
    names: &HashMap<String, Vec<(String, String)>>,
    parameters: &mut HashSet<String>,
) -> Option<Node<String>> {
    let is_found = |above: &str, name: &str| {
        words.iter().all(|word| above.contains(word) || name.contains(word))
            && words.iter().any(|word| name.contains(word))
    };

    let label = node.label.to_lowercase();
    let is_node_found = is_found(above, &label);
    let path = format!("{above} {label}");

    let on_page = names.get(&node.key).into_iter().flatten().filter(|(_, name)| is_found(&path, name));
    let mut count = 0;
    for (id, _) in on_page {
        parameters.insert(id.clone());
        count += 1;
    }

    let mut children = Vec::new();
    for child in &node.children {
        match find_in(child, &path, words, names, parameters) {
            Some(found) => {
                count += found.count.unwrap_or_default();
                children.push(found);
            }
            // All of a page that was found itself can be looked at.
            None if is_node_found => children.push(child.clone()),
            None => {}
        }
    }

    if !is_node_found && children.is_empty() && count == 0 {
        return None;
    }

    Some(Node { count: (count > 0).then_some(count), children, ..node.clone() })
}

/// A default as the control of its parameter would show it.
fn shown_default(default: &ParameterValue, widget: &WidgetType) -> String {
    match (default, widget) {
        (ParameterValue::Integer(value), WidgetType::Dropdown { options, .. }) => options
            .iter()
            .find(|(option, _)| option == value)
            .map_or_else(|| value.to_string(), |(_, text)| clean(text).replace('\n', " ")),
        (ParameterValue::Integer(value), _) => value.to_string(),
        (ParameterValue::Float(value), _) => value.to_string(),
        (ParameterValue::Text(text), _) if text.is_empty() => "–".into(),
        (ParameterValue::Text(text), _) => text.clone(),
        (ParameterValue::Bytes(octets), _) => octets.iter().map(|octet| format!("{octet:02X}")).collect(),
    }
}

/// Products break their lines as Windows does.
fn clean(text: &str) -> String {
    text.replace("\r\n", "\n")
}

fn take_node(node: FormNode, kinds: &mut HashMap<String, NodeType>) -> Node<String> {
    let icon = if node.is_group() { icons::PARAMETER_GROUP } else { icons::PARAMETER_PAGE };
    let name = match node.node_type {
        // The pages that are in no channel, for which products have no name.
        NodeType::DeviceSettings => texts().device_settings.to_owned(),
        _ => clean(&node.name).replace('\n', " "),
    };
    let name = if name.trim().is_empty() { "–" } else { name.trim() };
    kinds.insert(node.id.clone(), node.node_type);

    let children = node.children.into_iter().map(|child| take_node(child, kinds)).collect();
    Node::new(node.id, icon, name).with_children(children)
}

fn find_node<'a>(nodes: &'a [Node<String>], key: &str) -> Option<&'a Node<String>> {
    nodes.iter().find_map(|node| if node.key == key { Some(node) } else { find_node(&node.children, key) })
}

/// The name of a parameter at the left, and its control beside it.
fn in_two_columns(ui: &mut Ui, name: impl FnOnce(&mut Ui), control: impl FnOnce(&mut Ui)) {
    let width = (ui.available_width() * NAME_SHARE).clamp(80.0, 420.0);

    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(width);
            // On the line of the text in a control.
            ui.add_space(5.0);
            name(ui);
        });
        ui.vertical(control);
    });
}

/// Two options are in sight at once, more of them in a list. Returns the
/// value of one just chosen.
fn show_options(ui: &mut Ui, name: &str, options: &[(i64, String)], current: usize) -> Option<i64> {
    let mut chosen = current;

    if options.len() <= 2 {
        ui.horizontal_wrapped(|ui| {
            for (index, (_, text)) in options.iter().enumerate() {
                ui.radio_value(&mut chosen, index, clean(text));
            }
        });
    } else {
        let text = options.get(current).map(|(_, text)| clean(text)).unwrap_or_default();
        let list = ComboBox::from_id_salt("options").selected_text(&text).width(FIELD_WIDTH).truncate();

        let shown = list.show_ui(ui, |ui| {
            for (index, (_, text)) in options.iter().enumerate() {
                ui.selectable_value(&mut chosen, index, clean(text));
            }
        });
        shown.response.widget_info(|| {
            let mut info = WidgetInfo::labeled(accesskit::Role::ComboBox, true, clean(name));
            info.current_text_value = Some(text.clone());
            info
        });
    }

    if chosen == current { None } else { options.get(chosen).map(|(value, _)| *value) }
}

fn shown_value(widget: &WidgetType) -> String {
    match widget {
        WidgetType::Number { value, .. } => value.to_string(),
        WidgetType::Float { value, .. } => value.to_string(),
        WidgetType::Text { value } | WidgetType::ReadOnly { value } => value.clone(),
        WidgetType::Dropdown { .. } => String::new(),
    }
}

/// The value that `text` stands for, or why there is none. `None` where it
/// is the value the parameter has.
fn read(name: &str, text: &str, widget: &WidgetType) -> Option<Result<ParameterValue, String>> {
    if text == shown_value(widget) {
        return None;
    }

    let number = text.trim();
    let no_number = || (texts().no_number)(number);
    let outside = |min: String, max: String| format!("{}: {}", clean(name), (texts().between)(&min, &max));

    match widget {
        WidgetType::Number { value, min, max } => Some(match number.parse::<i64>() {
            Ok(typed) if typed == *value => return None,
            Ok(typed) if min.is_some_and(|min| typed < min) || max.is_some_and(|max| typed > max) => {
                let bound = |bound: &Option<i64>| bound.map_or_else(|| "…".to_owned(), |bound| bound.to_string());
                Err(outside(bound(min), bound(max)))
            }
            Ok(typed) => Ok(ParameterValue::Integer(typed)),
            Err(_) => Err(no_number()),
        }),
        // Both ways to write the point are taken, whatever the language.
        WidgetType::Float { value, min, max } => Some(match number.replace(',', ".").parse::<f64>() {
            Ok(typed) if typed == *value => return None,
            Ok(typed) if (*min..=*max).contains(&typed) => Ok(ParameterValue::Float(typed)),
            Ok(_) => Err(outside(min.to_string(), max.to_string())),
            Err(_) => Err(no_number()),
        }),
        WidgetType::Text { .. } => Some(Ok(ParameterValue::Text(text.to_owned()))),
        WidgetType::Dropdown { .. } | WidgetType::ReadOnly { .. } => None,
    }
}

/// `None` for a picture that is not there, or of a kind or a size that
/// cannot be drawn. The page is of use without it.
fn load_picture(ui: &Ui, product: &ProductEditor, ref_id: &str) -> Option<TextureHandle> {
    let picture = product.picture(ref_id)?;

    // Some products name a picture against its content.
    let decoded = ImageReader::new(Cursor::new(&picture.bytes)).with_guessed_format().ok()?.decode().ok()?;
    let largest = ui.input(|input| input.max_texture_side) as u32;
    if decoded.width() > largest || decoded.height() > largest {
        return None;
    }

    let size = [decoded.width() as usize, decoded.height() as usize];
    let image = ColorImage::from_rgba_unmultiplied(size, &decoded.to_rgba8());

    Some(ui.ctx().load_texture(ref_id, image, TextureOptions::LINEAR))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_read_within_its_bounds() {
        let level = WidgetType::Number { value: 60, min: Some(0), max: Some(100) };

        assert_eq!(read("Level", " 70 ", &level), Some(Ok(ParameterValue::Integer(70))));
        assert_eq!(read("Level", "060", &level), None, "it has that value");
        assert_eq!(read("Level", "101", &level), Some(Err("Level: From 0 to 100".into())));
        assert_eq!(read("Level", "bright", &level), Some(Err("“bright” is no number".into())));
    }

    #[test]
    fn a_search_goes_by_the_names_of_the_pages_as_well() {
        let node = |key: &str, label: &str| Node::new(key.to_owned(), icons::PARAMETER_PAGE, label);
        let times = |key: &str| (key.to_owned(), vec![(format!("{key}-time"), "switch-off time".to_owned())]);
        let channel = |key: &str, label: &str| node(key, label).with_children(vec![node(&format!("{key}1"), "Times")]);
        let root = node("root", "Channels").with_children(vec![channel("a", "Channel A"), channel("b", "Channel B")]);
        let names = HashMap::from([times("a1"), times("b1")]);

        let find = |text: &str| {
            let words: Vec<&str> = text.split_whitespace().collect();
            let mut parameters = HashSet::new();
            let found = find_in(&root, "", &words, &names, &mut parameters);
            let mut parameters: Vec<_> = parameters.into_iter().collect();
            parameters.sort();
            (found, parameters)
        };

        let (found, parameters) = find("switch-off");
        assert_eq!(parameters, ["a1-time", "b1-time"]);
        assert_eq!(found.expect("two are found").count, Some(2));

        let (found, parameters) = find("off b");
        assert_eq!(parameters, ["b1-time"]);
        assert_eq!(found.expect("one is found").children.len(), 1);

        // A page comes with what is in it, though that is no parameter found.
        let (found, parameters) = find("channel a");
        assert!(parameters.is_empty());
        assert_eq!(found.expect("a page is found").children[0].children.len(), 1);

        assert!(find("dimming").0.is_none());
    }

    #[test]
    fn a_comma_and_a_point_are_the_same_in_a_fraction() {
        let offset = WidgetType::Float { value: 0.5, min: -5.0, max: 5.0 };

        assert_eq!(read("Offset", "1,5", &offset), Some(Ok(ParameterValue::Float(1.5))));
        assert_eq!(read("Offset", "0.50", &offset), None);
        assert!(matches!(read("Offset", "NaN", &offset), Some(Err(_))));
    }
}
