//! One open project: a toolbar, any number of panes, and the properties of
//! what is selected.
//!
//! A pane is a tree with a table beside it. There can be several, so that
//! devices and group addresses, or two lines, can be seen together.

use std::collections::BTreeMap;
use std::time::Duration;

use eframe::egui::containers::menu::MenuButton;
use eframe::egui::{
    Align, Align2, Button, CentralPanel, Color32, CursorIcon, FontId, Frame, Key, Label, Layout as Arrangement, Margin,
    Modifiers, Panel, PointerButton, Popup, Rect, RichText, ScrollArea, Sense, TextStyle, Ui, UiBuilder, Vec2,
    WidgetInfo, accesskit, pos2, vec2,
};
use zweidraehte_editor::Session;

use crate::connection::Interfaces;
use crate::contents::{self, Section, Tab};
use crate::icons::{self, Icon};
use crate::layout::{Direction, Layout, PaneId, SPLITTER};
use crate::navigation::{History, Item, Place, View};
use crate::table::RowAction;
use crate::theme::{Palette, bold_family, strong};
use crate::tree::{Node, TreeState, path_to};
use crate::widgets::{icon_button, tab_button, tool_button};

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
    fn new(session: &Session, view: View) -> Self {
        let project = session.editor().project();
        let place = Place::start(view);
        let nodes = contents::tree(project, view);

        // Every view starts with its first level open, which is enough to
        // see how the project is laid out.
        let mut tree = TreeState::default();
        for node in View::ALL.into_iter().flat_map(|view| contents::tree(project, view)) {
            tree.set_open(node.key.clone(), node.key != Item::NoSpace);
        }

        Self { nodes, tabs: contents::tabs(session, view, &place.item), tree, active_tab: 0, place }
    }

    fn go_to(&mut self, session: &Session, place: Place) {
        if self.place.view != place.view {
            self.nodes = contents::tree(session.editor().project(), place.view);
        }

        // From one line to the next, stay on the tab for the devices.
        let title = self.tabs.get(self.active_tab).map(|tab| tab.title);
        self.tabs = contents::tabs(session, place.view, &place.item);
        self.active_tab = self.tabs.iter().position(|tab| Some(tab.title) == title).unwrap_or(0);

        self.tree.reveal(&self.nodes, &place.item);
        self.place = place;
    }

    /// Show the project as it is now, in the same place if that is still
    /// there.
    fn refresh(&mut self, session: &Session) {
        self.nodes = contents::tree(session.editor().project(), self.place.view);

        if path_to(&self.nodes, &self.place.item).is_none() {
            return self.go_to(session, Place::start(self.place.view));
        }

        let title = self.tabs.get(self.active_tab).map(|tab| tab.title);
        let before = std::mem::replace(&mut self.tabs, contents::tabs(session, self.place.view, &self.place.item));

        for old in before {
            if let Some(tab) = self.tabs.iter_mut().find(|tab| tab.title == old.title) {
                tab.table.look_like(old.table);
            }
        }
        self.active_tab = self.tabs.iter().position(|tab| Some(tab.title) == title).unwrap_or(0);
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
    fn path(&self) -> Vec<(Icon, String, Item)> {
        let view = self.place.view;
        let mut path = vec![(view.icon(), view.label().to_owned(), Item::Project)];

        if self.place.item != Item::Project {
            let nodes = path_to(&self.nodes, &self.place.item).unwrap_or_default();
            path.extend(nodes.into_iter().map(|node| (node.icon, node.label.clone(), node.key.clone())));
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
    Split(Direction),
    Close,
}

// ================================================================================
// The project
// ================================================================================

pub struct Workspace {
    session: Session,
    /// The revision of the project that the panes show.
    shown_revision: u64,
    panes: BTreeMap<PaneId, Pane>,
    layout: Layout,
    /// The pane last clicked. The toolbar and the properties are about it.
    focused: PaneId,
    next_pane: PaneId,
    history: History,

    shows_properties: bool,
    section: Section,

    /// The width of every tree, so that trees on top of each other line up.
    /// A narrow pane gives its tree less.
    tree_width: f32,
}

const MIN_TREE_WIDTH: f32 = 120.0;
/// The most of a pane that its tree takes.
const TREE_SHARE: f32 = 0.45;
/// A pane smaller than twice this cannot be split further.
const MIN_PANE: Vec2 = vec2(300.0, 150.0);

const BAR_HEIGHT: f32 = 32.0;

/// How often to look whether a product package is read.
const PRODUCT_POLL: Duration = Duration::from_millis(100);

impl Workspace {
    pub fn new(mut session: Session) -> Self {
        session.load_product_labels();
        let project = session.editor().project();

        // A project without rooms has nothing to show under buildings yet.
        let first = if project.spaces.is_empty() { View::Topology } else { View::Buildings };
        let panes = [Pane::new(&session, first), Pane::new(&session, View::GroupAddresses)];

        let mut layout = Layout::new(0);
        layout.split(0, Direction::Below, 0.6, 1);

        Self {
            shown_revision: session.editor().revision(),
            session,
            next_pane: panes.len(),
            panes: panes.into_iter().enumerate().collect(),
            layout,
            focused: 0,
            history: History::default(),
            shows_properties: true,
            section: Section::Settings,
            tree_width: 300.0,
        }
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    /// What the panes show, for the project's tab in the window.
    pub fn summary(&self) -> String {
        let mut views: Vec<&str> = self.layout.panes().iter().map(|pane| self.panes[pane].place.view.label()).collect();
        views.dedup();

        views.join(", ")
    }

    /// Take what other threads have read, and show the project as it is now.
    fn refresh(&mut self, ui: &Ui) {
        let has_news = self.session.poll_products();

        if self.session.is_loading_products() {
            ui.ctx().request_repaint_after(PRODUCT_POLL);
        }

        let revision = self.session.editor().revision();
        if revision == self.shown_revision && !has_news {
            return;
        }

        if revision != self.shown_revision {
            self.shown_revision = revision;
            self.session.load_product_labels();
        }

        for pane in self.panes.values_mut() {
            pane.refresh(&self.session);
        }
    }

    // ================================================================================
    // Splitting and closing panes
    // ================================================================================

    fn split(&mut self, pane: PaneId, direction: Direction) {
        let new = self.next_pane;
        self.next_pane += 1;

        // A view that is not on screen yet is most likely what the room is
        // for. With all of them there, show the same place twice.
        let is_shown = |view: &View| self.panes.values().any(|pane| pane.place.view == *view);
        let place = View::ALL
            .into_iter()
            .find(|view| !is_shown(view))
            .map_or_else(|| self.panes[&pane].place.clone(), Place::start);

        let mut added = Pane::new(&self.session, place.view);
        added.go_to(&self.session, place);

        self.panes.insert(new, added);
        self.layout.split(pane, direction, 0.5, new);
        self.focused = new;
    }

    /// The last pane stays.
    fn close(&mut self, pane: PaneId) {
        self.layout.close(pane);
        let left = self.layout.panes();

        if !left.contains(&pane) {
            self.panes.remove(&pane);
            self.history.forget(pane);
        }

        if !left.contains(&self.focused) {
            self.focused = left[0];
        }
    }

    fn close_others(&mut self) {
        for pane in self.layout.panes() {
            if pane != self.focused {
                self.close(pane);
            }
        }
    }

    // ================================================================================
    // Moving around
    // ================================================================================

    fn go_to(&mut self, pane: PaneId, place: Place) {
        self.history.record(pane, self.panes[&pane].place.clone(), place.clone());
        self.move_to(pane, place);
    }

    fn move_to(&mut self, pane: PaneId, place: Place) {
        self.focused = pane;

        if let Some(pane) = self.panes.get_mut(&pane) {
            pane.go_to(&self.session, place);
        }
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

    /// Go to `item` in the pane itself if its view has it, else in the first
    /// pane that has it, else in the pane itself after switching to a view
    /// that has it.
    fn open(&mut self, pane: PaneId, item: Item) {
        let has_item = |pane: &PaneId| path_to(&self.panes[pane].nodes, &item).is_some();
        let others = self.layout.panes().into_iter().filter(|other| *other != pane);

        if let Some(target) = std::iter::once(pane).chain(others).find(has_item) {
            let view = self.panes[&target].place.view;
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
        self.refresh(ui);

        let palette = Palette::from_ui(ui);
        let bar = Frame::new().fill(palette.panel).inner_margin(Margin::symmetric(8, 6));

        Panel::top("toolbar").frame(bar).show(ui, |ui| self.show_toolbar(ui, interfaces));

        let mut shows_properties = self.shows_properties;
        Panel::right("properties")
            .default_size(290.0)
            .size_range(220.0..=480.0)
            .frame(Frame::new().fill(palette.panel))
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
        ui.with_layout(Arrangement::right_to_left(Align::Center), |ui| {
            if tool_button(ui, self.shows_properties, icons::PROPERTIES, "Properties").clicked() {
                self.shows_properties = !self.shows_properties;
            }

            interfaces.show_selector(ui, &mut self.session);
            self.show_split_menu(ui);

            // The way to the item gets what the buttons leave, and is cut
            // off there.
            ui.with_layout(Arrangement::left_to_right(Align::Center), |ui| {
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

    fn show_split_menu(&mut self, ui: &mut Ui) {
        let is_split = self.layout.panes().len() > 1;

        let label = format!("{}  Split view  {}", icons::SPLIT_BELOW, icons::COLLAPSE);
        let button = MenuButton::from_button(Button::new(label).selected(is_split));

        button.ui(ui, |ui| {
            let mut entry = |enabled: bool, icon: &str, text: &str| {
                let is_clicked = ui.add_enabled(enabled, Button::new(format!("{icon}  {text}"))).clicked();

                if is_clicked {
                    ui.close();
                }

                is_clicked
            };

            if entry(true, icons::SPLIT_BELOW, "Split below") {
                self.split(self.focused, Direction::Below);
            }

            if entry(true, icons::SPLIT_BESIDE, "Split to the right") {
                self.split(self.focused, Direction::Beside);
            }

            if entry(is_split, icons::CLOSE, "Close this pane") {
                self.close(self.focused);
            }

            if entry(is_split, icons::SINGLE_PANE, "Keep only this pane") {
                self.close_others();
            }
        });
    }

    fn show_path(&mut self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);
        let pane = &self.panes[&self.focused];
        let path = pane.path();
        let view = pane.place.view;
        let mut target = None;

        for (index, (icon, label, item)) in path.iter().enumerate() {
            if index > 0 {
                ui.label(RichText::new("/").color(palette.text_weak));
            }

            ui.label(icon.text(&palette, 16.0));

            let is_last = index + 1 == path.len();
            let text = if is_last { strong(label) } else { RichText::new(label) };
            let sense = if is_last { Sense::hover() } else { Sense::click() };
            let response = ui.add(Label::new(text).truncate().sense(sense));

            if !is_last && response.on_hover_cursor(CursorIcon::PointingHand).clicked() {
                target = Some(item.clone());
            }
        }

        if let Some(item) = target {
            self.go_to(self.focused, Place { view, item });
        }
    }

    fn show_properties(&mut self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);
        let subject = self.panes[&self.focused].subject();
        let properties = contents::properties(&self.session, subject);

        ui.spacing_mut().item_spacing.y = 0.0;
        bar(ui, palette.panel, |ui| {
            ui.label(RichText::new(icons::PROPERTIES).size(16.0).color(palette.accent));
            ui.label(strong("Properties"));
        });
        self.show_sections(ui);

        let Some(properties) = properties else { return };

        Frame::new().inner_margin(12).show(ui, |ui| {
            ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;

                if self.section == Section::Settings {
                    show_field(ui, "Name", &properties.title);
                }

                let fields = properties.fields.iter().filter(|(section, ..)| *section == self.section);
                for (_, label, value) in fields.clone() {
                    show_field(ui, label, value);
                }

                if self.section != Section::Settings && fields.count() == 0 {
                    ui.weak(if self.section == Section::Comment { "No comment." } else { "Nothing more to say." });
                }
            });
        });
    }

    /// The tabs of the properties: an icon with its name below.
    fn show_sections(&mut self, ui: &mut Ui) {
        const HEIGHT: f32 = 46.0;

        let palette = Palette::from_ui(ui);
        let width = ui.available_width() / Section::ALL.len() as f32;

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;

            for section in Section::ALL {
                let (icon, name) = match section {
                    Section::Settings => (icons::SETTINGS, "Settings"),
                    Section::Comment => (icons::COMMENT, "Comment"),
                    Section::Information => (icons::INFORMATION, "Info"),
                };
                let is_active = self.section == section;

                let (area, response) = ui.allocate_exact_size(vec2(width, HEIGHT), Sense::click());
                response.widget_info(|| WidgetInfo::selected(accesskit::Role::Tab, true, is_active, name));

                if response.clicked() {
                    self.section = section;
                }

                let line = area.with_min_y(area.bottom() - 2.0);
                if is_active {
                    ui.painter().rect_filled(area, 0.0, palette.surface);
                    ui.painter().rect_filled(line, 0.0, palette.accent);
                } else if response.hovered() {
                    ui.painter().rect_filled(area, 0.0, palette.hovered);
                }

                let colour = if is_active { palette.accent } else { palette.text };
                let text = |ui: &Ui, y: f32, text: &str, font: FontId| {
                    ui.painter().text(pos2(area.center().x, area.top() + y), Align2::CENTER_CENTER, text, font, colour);
                };
                text(ui, 15.0, icon, FontId::proportional(17.0));
                text(ui, 33.0, name, TextStyle::Small.resolve(ui.style()));
            }
        });
        let bottom = ui.cursor().top();
        ui.painter().hline(ui.max_rect().x_range(), bottom, palette.border_stroke());
    }

    fn show_panes(&mut self, ui: &mut Ui) {
        let (panes, dividers) = self.layout.arrange(ui.available_rect_before_wrap());
        let mut action = None;

        for &(pane, area) in &panes {
            // A press anywhere in a pane focuses it, whatever it hits.
            if ui.rect_contains_pointer(area) && ui.input(|input| input.pointer.any_pressed()) {
                self.focused = pane;
            }

            if let Some(done) = self.show_pane(ui, pane, area, panes.len() > 1) {
                action = Some((pane, done));
            }
        }

        // The lines go over what is drawn already, so they can be grabbed
        // where a scroll bar ends next to them.
        for (index, divider) in dividers.iter().enumerate() {
            let cursor = match divider.direction {
                Direction::Below => CursorIcon::ResizeVertical,
                Direction::Beside => CursorIcon::ResizeHorizontal,
            };
            let moved = splitter(ui, ("panes", index), divider.area, cursor);

            let distance = if divider.direction == Direction::Below { moved.y } else { moved.x };
            if distance != 0.0 {
                self.layout.drag(divider, distance);
            }
        }

        match action {
            Some((pane, PaneAction::Select(item))) => {
                let view = self.panes[&pane].place.view;
                self.go_to(pane, Place { view, item });
            }
            Some((pane, PaneAction::Open(item))) => self.open(pane, item),
            Some((pane, PaneAction::Switch(view))) => self.go_to(pane, Place::start(view)),
            Some((pane, PaneAction::Split(direction))) => self.split(pane, direction),
            Some((pane, PaneAction::Close)) => self.close(pane),
            None => {}
        }
    }

    fn show_pane(&mut self, ui: &mut Ui, id: PaneId, area: Rect, has_others: bool) -> Option<PaneAction> {
        let palette = Palette::from_ui(ui);
        let pane = self.panes.get_mut(&id)?;

        let widest = (area.width() * TREE_SHARE).max(MIN_TREE_WIDTH);
        let divide_x = area.left() + self.tree_width.clamp(MIN_TREE_WIDTH, widest);
        let tree_area = area.with_max_x(divide_x);
        let table_area = area.with_min_x(divide_x + SPLITTER);

        let from_tree = within(ui, ("tree", id), tree_area, |ui| {
            let switched = show_view_selector(ui, pane.place.view);
            let selected = pane.tree.show(ui, &pane.nodes, &pane.place.item);

            selected.map(PaneAction::Select).or(switched.map(PaneAction::Switch))
        });
        let from_table = within(ui, ("table", id), table_area, |ui| show_tabs(ui, pane, area.size(), has_others));

        let between = area.with_min_x(divide_x).with_max_x(divide_x + SPLITTER);
        let moved = splitter(ui, ("tree", id), between, CursorIcon::ResizeHorizontal).x;
        if moved != 0.0 {
            self.tree_width = (divide_x - area.left() + moved).clamp(MIN_TREE_WIDTH, widest);
        }

        // The focused pane carries a line in the chosen colour.
        if has_others && self.focused == id {
            let line = Rect::from_min_size(area.min, vec2(area.width(), 2.0));
            ui.painter().rect_filled(line, 0.0, palette.accent);
        }

        from_tree.or(from_table)
    }
}

/// A property with its name above. It has the frame of an input field.
///
/// TODO: These become input fields with the editing.
fn show_field(ui: &mut Ui, name: &str, value: &str) {
    let palette = Palette::from_ui(ui);
    ui.label(strong(name));

    Frame::new().fill(palette.surface).stroke(palette.border_stroke()).inner_margin(Margin::symmetric(8, 4)).show(
        ui,
        |ui| {
            ui.set_width(ui.available_width());
            // The one place with text worth copying.
            ui.add(Label::new(value).wrap().selectable(true));
        },
    );
    ui.add_space(8.0);
}

/// Draw `contents` into `area`, cut off at its edges.
fn within<R>(ui: &mut Ui, name: (&str, PaneId), area: Rect, contents: impl FnOnce(&mut Ui) -> R) -> R {
    let builder = UiBuilder::new().id_salt(name).max_rect(area).layout(Arrangement::top_down(Align::Min));

    ui.scope_builder(builder, |ui| {
        ui.set_clip_rect(area.intersect(ui.clip_rect()));
        ui.spacing_mut().item_spacing.y = 0.0;
        contents(ui)
    })
    .inner
}

/// A line that can be dragged. Returns how far it was moved.
fn splitter(ui: &Ui, name: (&str, usize), area: Rect, cursor: CursorIcon) -> Vec2 {
    let palette = Palette::from_ui(ui);
    let response = ui.interact(area, ui.scope_id().with(("splitter", name)), Sense::drag()).on_hover_cursor(cursor);

    let is_active = response.hovered() || response.dragged();
    ui.painter().rect_filled(area, 0.0, if is_active { palette.accent } else { palette.border });

    response.drag_delta()
}

/// A bar across the top of a tree, a table or the properties.
fn bar<R>(ui: &mut Ui, fill: Color32, contents: impl FnOnce(&mut Ui) -> R) -> R {
    let palette = Palette::from_ui(ui);
    let (area, _) = ui.allocate_exact_size(vec2(ui.available_width(), BAR_HEIGHT), Sense::hover());

    ui.painter().rect_filled(area, 0.0, fill);
    ui.painter().hline(area.x_range(), area.bottom() - 0.5, palette.border_stroke());

    let inside = area.shrink2(vec2(8.0, 0.0));
    let builder = UiBuilder::new().max_rect(inside).layout(Arrangement::left_to_right(Align::Center));
    ui.scope_builder(builder, contents).inner
}

/// The head of a tree: what it shows, and all across it the menu for the
/// others.
fn show_view_selector(ui: &mut Ui, view: View) -> Option<View> {
    let palette = Palette::from_ui(ui);
    let (area, response) = ui.allocate_exact_size(vec2(ui.available_width(), BAR_HEIGHT), Sense::click());
    let name = format!("View: {}", view.label());
    response.widget_info(|| WidgetInfo::labeled(accesskit::Role::Button, true, &name));

    let fill = if response.hovered() { palette.hovered } else { palette.panel };
    ui.painter().rect_filled(area, 0.0, fill);
    ui.painter().hline(area.x_range(), area.bottom() - 0.5, palette.border_stroke());

    let text = |x: f32, align: Align2, text: &str, font: FontId, colour: Color32| {
        ui.painter().text(pos2(x, area.center().y), align, text, font, colour);
    };
    let icon = view.icon();
    let size = TextStyle::Body.resolve(ui.style()).size;
    text(
        area.left() + 10.0,
        Align2::LEFT_CENTER,
        icon.glyph,
        FontId::new(17.0, icon.family()),
        palette.tint(icon.tint),
    );
    text(area.left() + 34.0, Align2::LEFT_CENTER, view.label(), FontId::new(size, bold_family()), palette.text);
    text(area.right() - 10.0, Align2::RIGHT_CENTER, icons::COLLAPSE, FontId::proportional(14.0), palette.text_weak);

    let mut chosen = None;
    Popup::menu(&response).width(area.width()).show(|ui| {
        for other in View::ALL {
            let icon = other.icon().text(&palette, 16.0);

            if ui.add(Button::selectable(other == view, (icon, other.label()))).clicked() {
                chosen = Some(other);
                ui.close();
            }
        }
    });

    chosen
}

/// The tabs of a pane with the table of the active one, and at the right the
/// buttons that split and close the pane. `size` is that of the whole pane.
fn show_tabs(ui: &mut Ui, pane: &mut Pane, size: Vec2, has_others: bool) -> Option<PaneAction> {
    let palette = Palette::from_ui(ui);
    let mut action = None;

    bar(ui, palette.strip, |ui| {
        ui.with_layout(Arrangement::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            ui.spacing_mut().button_padding.x = 4.0;

            if has_others && icon_button(ui, true, icons::CLOSE, "Close pane").clicked() {
                action = Some(PaneAction::Close);
            }

            let is_wide = size.x >= 2.0 * MIN_PANE.x;
            if icon_button(ui, is_wide, icons::SPLIT_BESIDE, "Split pane to the right").clicked() {
                action = Some(PaneAction::Split(Direction::Beside));
            }

            let is_high = size.y >= 2.0 * MIN_PANE.y;
            if icon_button(ui, is_high, icons::SPLIT_BELOW, "Split pane below").clicked() {
                action = Some(PaneAction::Split(Direction::Below));
            }

            ui.with_layout(Arrangement::left_to_right(Align::Center), |ui| {
                // A narrow pane cuts its tabs off before the buttons.
                ui.set_clip_rect(ui.max_rect().intersect(ui.clip_rect()));

                for (index, tab) in pane.tabs.iter().enumerate() {
                    if tab_button(ui, index == pane.active_tab, tab.icon, tab.title, tab.table.len()).clicked() {
                        pane.active_tab = index;
                    }
                }
            });
        });
    });

    let title = pane.path().pop().map(|(_, label, _)| label).unwrap_or_default();
    let tab = pane.tabs.get_mut(pane.active_tab)?;

    // A tab has a filter, a scroll position and column widths of its own.
    let opened = ui
        .push_id((tab.title, pane.place.view), |ui| {
            bar(ui, palette.panel, |ui| tab.table.show_bar(ui, &title));

            match tab.table.show(ui)? {
                RowAction::Open(entry) => Some(PaneAction::Open(entry.item.clone())),
                RowAction::Select(_) => None,
            }
        })
        .inner;

    action.or(opened)
}
