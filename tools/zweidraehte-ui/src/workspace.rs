//! One open project: a toolbar, one or two panes, and the properties of what
//! is selected.
//!
//! A pane is a tree with a table beside it. Two panes stand on top of each
//! other, so that devices and group addresses can be seen together.

use eframe::egui::containers::menu::MenuButton;
use eframe::egui::{
    Align, CentralPanel, CursorIcon, Frame, Key, Label, Layout, Margin, Modifiers, Panel, PointerButton, Rect,
    RichText, ScrollArea, Sense, Ui, UiBuilder, Vec2, pos2, vec2,
};
use zweidraehte_editor::Session;
use zweidraehte_project::AuthoredProject;

use crate::connection::Interfaces;
use crate::contents::{self, Tab};
use crate::icons;
use crate::navigation::{History, Item, Place, View};
use crate::table::RowAction;
use crate::theme::Palette;
use crate::tree::{Node, TreeState, path_to};
use crate::widgets::{icon_button, tab_button, toggle_button};

// ================================================================================
// One pane
// ================================================================================

/// A place in the project, and what is drawn of it. The nodes and the tabs
/// are kept until the place or the project changes.
struct Pane {
    place: Place,
    nodes: Vec<Node<Item>>,
    /// Shared by the views: an item with something below it is in one only.
    tree: TreeState<Item>,
    tabs: Vec<Tab>,
    active_tab: usize,
}

impl Pane {
    fn new(project: &AuthoredProject, view: View) -> Self {
        let place = Place::start(view);
        let nodes = contents::tree(project, view);

        // Every view starts with its first level open, which is enough to
        // see how the project is laid out.
        let mut tree = TreeState::default();
        for node in View::ALL.into_iter().flat_map(|view| contents::tree(project, view)) {
            tree.set_open(node.key.clone(), node.key != Item::NoSpace);
        }

        Self { nodes, tabs: contents::tabs(project, view, &place.item), tree, active_tab: 0, place }
    }

    fn go_to(&mut self, project: &AuthoredProject, place: Place) {
        if self.place.view != place.view {
            self.nodes = contents::tree(project, place.view);
        }

        // From one line to the next, stay on the tab for the devices.
        let title = self.tabs.get(self.active_tab).map(|tab| tab.title);
        self.tabs = contents::tabs(project, place.view, &place.item);
        self.active_tab = self.tabs.iter().position(|tab| Some(tab.title) == title).unwrap_or(0);

        self.tree.reveal(&self.nodes, &place.item);
        self.place = place;
    }

    /// What the properties are about: the row selected in the table, or
    /// else the item the table belongs to.
    fn subject(&self) -> &Item {
        let row = self.tabs.get(self.active_tab).and_then(|tab| tab.table.selected());

        row.map_or(&self.place.item, |entry| &entry.item)
    }

    /// The way to the item from the top of the tree. The node for the
    /// project stands beside the others and not above them, but is where
    /// every way starts.
    fn path(&self) -> Vec<(String, Item)> {
        let mut path = vec![(self.place.view.label().to_owned(), Item::Project)];

        if self.place.item != Item::Project {
            let nodes = path_to(&self.nodes, &self.place.item).unwrap_or_default();
            path.extend(nodes.into_iter().map(|node| (node.label.clone(), node.key.clone())));
        }

        path
    }
}

/// What the user did in a pane.
enum PaneAction {
    /// Go to an item of the view the pane shows.
    Select(Item),
    /// Go to an item from a table, which may be in another view.
    Open(Item),
    Switch(View),
}

// ================================================================================
// The project
// ================================================================================

pub struct Workspace {
    session: Session,
    panes: [Pane; 2],
    is_split: bool,
    /// The pane last clicked. The toolbar and the properties are about it.
    focused: usize,
    history: History,
    shows_properties: bool,

    /// The width both trees have.
    tree_width: f32,
    /// The part of the height that the upper pane takes.
    upper_share: f32,
}

const MIN_TREE_WIDTH: f32 = 160.0;
const MIN_TABLE_WIDTH: f32 = 240.0;
const MIN_PANE_HEIGHT: f32 = 140.0;
/// The line between two panes, which can be dragged.
const SPLITTER: f32 = 4.0;
const BAR_HEIGHT: f32 = 32.0;

impl Workspace {
    pub fn new(session: Session) -> Self {
        let project = session.editor().project();

        // A project without rooms has nothing to show under buildings yet.
        let first = if project.spaces.is_empty() { View::Topology } else { View::Buildings };
        let panes = [Pane::new(project, first), Pane::new(project, View::GroupAddresses)];

        Self {
            session,
            panes,
            is_split: true,
            focused: 0,
            history: History::default(),
            shows_properties: true,
            tree_width: 300.0,
            upper_share: 0.6,
        }
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    /// What the panes show, for the project's tab in the window.
    pub fn summary(&self) -> String {
        let views: Vec<&str> = self.visible_panes().map(|pane| self.panes[pane].place.view.label()).collect();

        views.join(", ")
    }

    /// The panes on screen. A single pane is the focused one, so hiding the
    /// other keeps what the user works with.
    fn visible_panes(&self) -> impl Iterator<Item = usize> + use<> {
        let panes = if self.is_split { 0..2 } else { self.focused..self.focused + 1 };

        panes.into_iter()
    }

    // ================================================================================
    // Moving around
    // ================================================================================

    fn go_to(&mut self, pane: usize, place: Place) {
        self.history.record(pane, self.panes[pane].place.clone(), place.clone());
        self.move_to(pane, place);
    }

    fn move_to(&mut self, pane: usize, place: Place) {
        self.focused = pane;
        self.panes[pane].go_to(self.session.editor().project(), place);
    }

    fn go_back(&mut self) {
        if let Some((pane, place)) = self.history.back() {
            self.move_to(pane, place);
        }
    }

    fn go_forward(&mut self) {
        if let Some((pane, place)) = self.history.forward() {
            self.move_to(pane, place);
        }
    }

    /// Go to `item` in the pane itself if its view has it, else in the other
    /// pane if that one has it, else in the pane itself after switching to a
    /// view that has it.
    fn open(&mut self, pane: usize, item: Item) {
        let has_item = |pane: &usize| path_to(&self.panes[*pane].nodes, &item).is_some();
        let others = self.visible_panes().filter(|other| *other != pane);

        if let Some(target) = std::iter::once(pane).chain(others).find(has_item) {
            let view = self.panes[target].place.view;
            return self.go_to(target, Place { view, item });
        }

        let view = match item {
            Item::Range(_) | Item::Net(_) => View::GroupAddresses,
            Item::Space(_) | Item::NoSpace => View::Buildings,
            Item::Project | Item::Area(_) | Item::Segment(_) | Item::Device(_) => View::Topology,
        };
        self.go_to(pane, Place { view, item });
    }

    // ================================================================================
    // Drawing
    // ================================================================================

    pub fn show(&mut self, ui: &mut Ui, interfaces: &mut Interfaces) {
        let palette = Palette::from_ui(ui);
        let bar = Frame::new().fill(palette.panel).inner_margin(Margin::symmetric(8, 6));

        Panel::top("toolbar").frame(bar).show(ui, |ui| self.show_toolbar(ui, interfaces));

        let mut shows_properties = self.shows_properties;
        Panel::right("properties")
            .default_size(300.0)
            .size_range(220.0..=480.0)
            .frame(Frame::new().fill(palette.panel).inner_margin(12))
            .show_collapsible(ui, &mut shows_properties, |ui| self.show_properties(ui));
        self.shows_properties = shows_properties;

        CentralPanel::default().frame(Frame::new().fill(palette.surface)).show(ui, |ui| self.show_panes(ui));

        self.handle_shortcuts(ui);
    }

    fn handle_shortcuts(&mut self, ui: &Ui) {
        let (back, forward) = ui.input_mut(|input| {
            let back = input.consume_key(Modifiers::ALT, Key::ArrowLeft);
            let forward = input.consume_key(Modifiers::ALT, Key::ArrowRight);

            (
                back || input.pointer.button_pressed(PointerButton::Extra1),
                forward || input.pointer.button_pressed(PointerButton::Extra2),
            )
        });

        if back {
            self.go_back();
        }

        if forward {
            self.go_forward();
        }
    }

    fn show_toolbar(&mut self, ui: &mut Ui, interfaces: &mut Interfaces) {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            toggle_button(ui, &mut self.shows_properties, icons::PROPERTIES, "Properties");
            toggle_button(ui, &mut self.is_split, icons::SPLIT, "Two panes");
            interfaces.show_selector(ui, &mut self.session);

            // The way to the item gets what the buttons leave, and is cut
            // off there.
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                if icon_button(ui, self.history.can_go_back(), icons::BACK, "Back").clicked() {
                    self.go_back();
                }

                if icon_button(ui, self.history.can_go_forward(), icons::FORWARD, "Forward").clicked() {
                    self.go_forward();
                }

                self.show_path(ui);
            });
        });
    }

    fn show_path(&mut self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);
        let pane = &self.panes[self.focused];
        let path = pane.path();
        let view = pane.place.view;
        let mut target = None;

        ui.label(RichText::new(view.icon()).color(palette.accent));

        for (index, (label, item)) in path.iter().enumerate() {
            if index > 0 {
                ui.label(RichText::new("/").color(palette.text_weak));
            }

            let is_last = index + 1 == path.len();
            let colour = if is_last { palette.text } else { palette.text_weak };
            let sense = if is_last { Sense::hover() } else { Sense::click() };
            let response = ui.add(Label::new(RichText::new(label).color(colour)).truncate().sense(sense));

            if !is_last && response.on_hover_cursor(CursorIcon::PointingHand).clicked() {
                target = Some(item.clone());
            }
        }

        if let Some(item) = target {
            self.go_to(self.focused, Place { view, item });
        }
    }

    fn show_properties(&self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);
        let subject = self.panes[self.focused].subject();
        let Some(properties) = contents::properties(self.session.editor().project(), subject) else { return };

        ui.add(Label::new(RichText::new(&properties.title).heading()).wrap());
        ui.add_space(8.0);

        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            for (label, value) in &properties.fields {
                ui.label(RichText::new(*label).small().color(palette.text_weak));

                // The one place with text worth copying.
                ui.add(Label::new(value).wrap().selectable(true));
                ui.add_space(8.0);
            }
        });
    }

    /// The panes on top of each other, their trees equally wide.
    fn show_panes(&mut self, ui: &mut Ui) {
        let area = ui.available_rect_before_wrap();
        let visible: Vec<usize> = self.visible_panes().collect();

        let widest_tree = (area.width() - MIN_TABLE_WIDTH).max(MIN_TREE_WIDTH);
        self.tree_width = self.tree_width.clamp(MIN_TREE_WIDTH, widest_tree);
        let divide_x = area.left() + self.tree_width;

        let mut action = None;
        let mut top = area.top();

        for &index in &visible {
            let is_last = Some(&index) == visible.last();
            let bottom = if is_last { area.bottom() } else { area.top() + self.upper_height(area.height()) };
            let rows = Rect::from_x_y_ranges(area.x_range(), top..=bottom);

            // A press anywhere in a pane focuses it, whatever it hits.
            if ui.rect_contains_pointer(rows) && ui.input(|input| input.pointer.any_pressed()) {
                self.focused = index;
            }

            if let Some(done) = self.show_pane(ui, index, rows, divide_x) {
                action = Some((index, done));
            }

            top = bottom + SPLITTER;
        }

        // ----------------------------------------------------------------
        // The lines between the panes, over what is drawn already
        // ----------------------------------------------------------------

        let between = Rect::from_min_max(pos2(divide_x, area.top()), pos2(divide_x + SPLITTER, area.bottom()));
        self.tree_width += splitter(ui, "tree and table", between, CursorIcon::ResizeHorizontal).x;

        if visible.len() == 2 {
            let y = area.top() + self.upper_height(area.height());
            let between = Rect::from_min_max(pos2(area.left(), y), pos2(area.right(), y + SPLITTER));
            let moved = splitter(ui, "upper and lower pane", between, CursorIcon::ResizeVertical).y;
            self.upper_share = (self.upper_share + moved / area.height()).clamp(0.1, 0.9);
        }

        match action {
            Some((pane, PaneAction::Select(item))) => {
                let view = self.panes[pane].place.view;
                self.go_to(pane, Place { view, item });
            }
            Some((pane, PaneAction::Open(item))) => self.open(pane, item),
            Some((pane, PaneAction::Switch(view))) => self.go_to(pane, Place::start(view)),
            None => {}
        }
    }

    fn upper_height(&self, height: f32) -> f32 {
        let most = (height - SPLITTER - MIN_PANE_HEIGHT).max(MIN_PANE_HEIGHT);

        (height * self.upper_share).clamp(MIN_PANE_HEIGHT, most)
    }

    fn show_pane(&mut self, ui: &mut Ui, index: usize, area: Rect, divide_x: f32) -> Option<PaneAction> {
        let is_focused = self.is_split && self.focused == index;
        let pane = &mut self.panes[index];
        let palette = Palette::from_ui(ui);

        let tree_area = Rect::from_x_y_ranges(area.left()..=divide_x, area.y_range());
        let table_area = Rect::from_x_y_ranges(divide_x + SPLITTER..=area.right(), area.y_range());

        let from_tree = within(ui, ("tree", index), tree_area, |ui| {
            let switched = show_view_selector(ui, pane.place.view);
            let selected = pane.tree.show(ui, &pane.nodes, &pane.place.item);

            selected.map(PaneAction::Select).or(switched.map(PaneAction::Switch))
        });

        let from_table = within(ui, ("table", index), table_area, |ui| show_tabs(ui, pane));

        // The focused pane carries a line in the accent colour.
        if is_focused {
            let line = Rect::from_min_size(area.min, vec2(area.width(), 2.0));
            ui.painter().rect_filled(line, 0.0, palette.accent);
        }

        from_tree.or(from_table)
    }
}

/// Draw `contents` into `area`, cut off at its edges.
fn within<R>(ui: &mut Ui, name: (&str, usize), area: Rect, contents: impl FnOnce(&mut Ui) -> R) -> R {
    let builder = UiBuilder::new().id_salt(name).max_rect(area).layout(Layout::top_down(Align::Min));

    ui.scope_builder(builder, |ui| {
        ui.set_clip_rect(area.intersect(ui.clip_rect()));
        ui.spacing_mut().item_spacing.y = 0.0;
        contents(ui)
    })
    .inner
}

/// A line that can be dragged. Returns how far it was moved.
fn splitter(ui: &Ui, name: &str, area: Rect, cursor: CursorIcon) -> Vec2 {
    let palette = Palette::from_ui(ui);
    let response = ui.interact(area, ui.scope_id().with(("splitter", name)), Sense::drag()).on_hover_cursor(cursor);

    let is_active = response.hovered() || response.dragged();
    ui.painter().rect_filled(area, 0.0, if is_active { palette.accent } else { palette.border });

    response.drag_delta()
}

/// A bar across the top of a tree or a table.
fn bar<R>(ui: &mut Ui, contents: impl FnOnce(&mut Ui) -> R) -> R {
    let palette = Palette::from_ui(ui);
    let (area, _) = ui.allocate_exact_size(vec2(ui.available_width(), BAR_HEIGHT), Sense::hover());

    ui.painter().rect_filled(area, 0.0, palette.panel);
    ui.painter().hline(area.x_range(), area.bottom() - 0.5, palette.border_stroke());

    let inside = area.shrink2(vec2(8.0, 0.0));
    let builder = UiBuilder::new().max_rect(inside).layout(Layout::left_to_right(Align::Center));
    ui.scope_builder(builder, contents).inner
}

fn show_view_selector(ui: &mut Ui, view: View) -> Option<View> {
    bar(ui, |ui| {
        let mut chosen = None;

        let button = MenuButton::new(format!("{} {} {}", view.icon(), view.label(), icons::COLLAPSE));
        button.ui(ui, |ui| {
            for other in View::ALL {
                let label = format!("{} {}", other.icon(), other.label());

                if ui.selectable_label(other == view, label).clicked() {
                    chosen = Some(other);
                    ui.close();
                }
            }
        });

        chosen
    })
}

fn show_tabs(ui: &mut Ui, pane: &mut Pane) -> Option<PaneAction> {
    bar(ui, |ui| {
        for (index, tab) in pane.tabs.iter().enumerate() {
            if tab_button(ui, index == pane.active_tab, tab.icon, tab.title, tab.table.len()).clicked() {
                pane.active_tab = index;
            }
        }
    });

    let title = pane.path().pop().map(|(label, _)| label).unwrap_or_default();
    let tab = pane.tabs.get_mut(pane.active_tab)?;

    // A tab has a filter, a scroll position and column widths of its own.
    ui.push_id((tab.title, pane.place.view), |ui| {
        bar(ui, |ui| tab.table.show_bar(ui, &title));

        match tab.table.show(ui)? {
            RowAction::Open(entry) => Some(PaneAction::Open(entry.item.clone())),
            RowAction::Select(_) => None,
        }
    })
    .inner
}
