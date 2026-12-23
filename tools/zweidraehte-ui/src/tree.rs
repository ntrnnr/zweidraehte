//! A tree of which only the rows in sight are drawn.
//!
//! The tree knows nothing of projects: a node carries a key of the caller's
//! choice, and the state says which keys are open and which one is selected.

use std::collections::HashSet;
use std::hash::Hash;

use eframe::egui::{
    Align2, EventFilter, FontId, Id, Key, Rect, ScrollArea, Sense, TextStyle, TextWrapMode, Ui, WidgetInfo, WidgetText,
    accesskit, pos2, vec2,
};

use crate::icons::{self, Icon};
use crate::language::texts;
use crate::theme::Palette;
use crate::widgets::badge;

#[derive(Debug, Clone)]
pub struct Node<K> {
    /// Names the node in the whole tree.
    pub key: K,
    pub icon: Icon,
    pub label: String,
    /// How many things are in the node, where that is worth saying.
    pub count: Option<usize>,
    /// Whether to highlight the node.
    pub is_marked: bool,
    pub children: Vec<Self>,
}

impl<K> Node<K> {
    pub fn new(key: K, icon: Icon, label: impl Into<String>) -> Self {
        Self { key, icon, label: label.into(), count: None, is_marked: false, children: Vec::new() }
    }

    pub fn with_children(mut self, children: Vec<Self>) -> Self {
        self.children = children;
        self
    }

    pub fn with_count(mut self, count: usize) -> Self {
        self.count = Some(count);
        self
    }
}

#[derive(Debug)]
pub struct TreeState<K> {
    open: HashSet<K>,
    /// Scroll to the selected node the next time the tree is drawn.
    reveal: bool,
}

impl<K> Default for TreeState<K> {
    fn default() -> Self {
        Self { open: HashSet::new(), reveal: false }
    }
}

type Menu<'a, K> = &'a mut dyn FnMut(&mut Ui, &Node<K>);

/// One row as it is drawn: a node, how deep it is, and its parent's row.
struct Row<'a, K> {
    node: &'a Node<K>,
    depth: usize,
    parent: Option<usize>,
}

const ROW_HEIGHT: f32 = 24.0;
const INDENT: f32 = 16.0;
const ICON_WIDTH: f32 = 22.0;

impl<K: Clone + Eq + Hash> TreeState<K> {
    pub fn set_open(&mut self, key: K, open: bool) {
        if open {
            self.open.insert(key);
        } else {
            self.open.remove(&key);
        }
    }

    /// Open everything above `key` and scroll to it, so a node selected
    /// somewhere else is in sight here.
    pub fn reveal(&mut self, nodes: &[Node<K>], key: &K) {
        let Some(above) = path_to(nodes, key) else { return };

        self.open.extend(above.iter().rev().skip(1).map(|node| node.key.clone()));
        self.reveal = true;
    }

    /// Draw the tree and return the key the user selected, if any. The caller
    /// owns the selection, since other parts of the window change it as well.
    pub fn show(&mut self, ui: &mut Ui, nodes: &[Node<K>], selected: &K) -> Option<K> {
        self.show_nodes(ui, nodes, selected, None)
    }

    /// [`Self::show`] with a menu on the other mouse button. `menu` fills in
    /// the one of the node it is given.
    pub fn show_with_menu(
        &mut self,
        ui: &mut Ui,
        nodes: &[Node<K>],
        selected: &K,
        mut menu: impl FnMut(&mut Ui, &Node<K>),
    ) -> Option<K> {
        self.show_nodes(ui, nodes, selected, Some(&mut menu))
    }

    fn show_nodes(&mut self, ui: &mut Ui, nodes: &[Node<K>], selected: &K, mut menu: Option<Menu<'_, K>>) -> Option<K> {
        let mut rows = Vec::new();
        self.collect_rows(nodes, 0, None, &mut rows);

        // The rows are one widget to the keyboard: one of them has the
        // selection, and the arrow keys move it.
        let focus = ui.scope_id().with("tree");
        let selected_row = rows.iter().position(|row| row.node.key == *selected);
        let mut chosen = self.handle_keys(ui, focus, &rows, selected_row);

        let mut scroll = ScrollArea::vertical().auto_shrink(false);
        let to_reveal = if std::mem::take(&mut self.reveal) { selected_row } else { None };

        if let Some(row) = to_reveal {
            let middle = row as f32 * ROW_HEIGHT - (ui.available_height() - ROW_HEIGHT) / 2.0;
            scroll = scroll.vertical_scroll_offset(middle.max(0.0));
        }

        ui.spacing_mut().item_spacing.y = 0.0;
        let mut toggled = None;

        scroll.show_rows(ui, ROW_HEIGHT, rows.len(), |ui, in_sight| {
            for index in in_sight {
                let row = &rows[index];

                match self.show_row(ui, row, Some(index) == selected_row, &mut menu) {
                    Some(Click::Select) => {
                        ui.memory_mut(|memory| memory.request_focus(focus));
                        chosen = Some(row.node.key.clone());
                    }
                    Some(Click::Toggle) => toggled = Some(row.node.key.clone()),
                    None => {}
                }
            }
        });

        if let Some(key) = toggled {
            let open = !self.open.contains(&key);
            self.set_open(key, open);
        }

        chosen.filter(|key| key != selected)
    }

    fn collect_rows<'a>(&self, nodes: &'a [Node<K>], depth: usize, parent: Option<usize>, rows: &mut Vec<Row<'a, K>>) {
        for node in nodes {
            rows.push(Row { node, depth, parent });

            if self.open.contains(&node.key) {
                self.collect_rows(&node.children, depth + 1, Some(rows.len() - 1), rows);
            }
        }
    }

    /// Up and down move the selection. Right opens a node and left closes it;
    /// on one that is closed already, left goes to the node it is in.
    fn handle_keys(&mut self, ui: &mut Ui, focus: Id, rows: &[Row<'_, K>], selected_row: Option<usize>) -> Option<K> {
        ui.interact(ui.max_rect(), focus, Sense::focusable_noninteractive());

        if !ui.memory(|memory| memory.has_focus(focus)) {
            return None;
        }

        // Otherwise egui takes the arrow keys to move the focus itself.
        let arrows = EventFilter { vertical_arrows: true, horizontal_arrows: true, ..EventFilter::default() };
        ui.memory_mut(|memory| memory.set_focus_lock_filter(focus, arrows));

        let current = selected_row?;
        let node = rows[current].node;
        let is_open = self.open.contains(&node.key);
        // With Alt or Ctrl a key means something else.
        let pressed = |key| ui.input(|input| input.modifiers.is_none() && input.key_pressed(key));

        let target = if pressed(Key::ArrowDown) {
            Some(current + 1)
        } else if pressed(Key::ArrowUp) {
            current.checked_sub(1)
        } else if pressed(Key::ArrowRight) && !node.children.is_empty() {
            self.set_open(node.key.clone(), true);
            None
        } else if pressed(Key::ArrowLeft) && is_open {
            self.set_open(node.key.clone(), false);
            None
        } else if pressed(Key::ArrowLeft) {
            rows[current].parent
        } else {
            None
        };

        let target = rows.get(target?)?;
        self.reveal = true;
        Some(target.node.key.clone())
    }

    fn show_row(
        &self,
        ui: &mut Ui,
        row: &Row<'_, K>,
        is_selected: bool,
        menu: &mut Option<Menu<'_, K>>,
    ) -> Option<Click> {
        let Row { node, depth, .. } = row;
        let palette = Palette::from_ui(ui);
        let is_open = self.open.contains(&node.key);

        let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), ROW_HEIGHT), Sense::click());
        response.widget_info(|| WidgetInfo::selected(accesskit::Role::TreeItem, true, is_selected, &node.label));

        // ----------------------------------------------------------------
        // Background, then from left to right: arrow, icon, label, count
        // ----------------------------------------------------------------

        if let Some(menu) = menu {
            response.context_menu(|ui| menu(ui, node));
        }

        if is_selected {
            ui.painter().rect_filled(rect, 0.0, palette.selected);
        } else if response.hovered() {
            ui.painter().rect_filled(rect, 0.0, palette.hovered);
        }

        let font = TextStyle::Body.resolve(ui.style());
        let icon_font = FontId::new(font.size + 3.0, node.icon.family());

        let arrow = Rect::from_min_size(
            pos2(rect.left() + 4.0 + *depth as f32 * INDENT, rect.top()),
            vec2(INDENT, rect.height()),
        );

        if !node.children.is_empty() {
            let glyph = if is_open { icons::COLLAPSE } else { icons::EXPAND };
            ui.painter().text(arrow.center(), Align2::CENTER_CENTER, glyph, font.clone(), palette.text_weak);
        }

        let icon_at = pos2(arrow.right() + 2.0, rect.center().y);
        ui.painter().text(icon_at, Align2::LEFT_CENTER, node.icon.glyph, icon_font, palette.tint(node.icon.tint));

        let mut right = rect.right() - 8.0;

        if let Some(count) = node.count {
            right = badge(ui, pos2(right, rect.center().y), count).left() - 8.0;
        }

        let left = arrow.right() + ICON_WIDTH;
        let label = WidgetText::from(node.label.as_str()).into_galley(
            ui,
            Some(TextWrapMode::Truncate),
            (right - left).max(0.0),
            TextStyle::Body,
        );
        let is_cut = label.elided;
        let top = rect.center().y - label.size().y / 2.0;
        let at = pos2(left, top);

        // Only behind the text, so that a selected row still looks selected.
        if node.is_marked {
            ui.ctx().accesskit_node_builder(response.id, |node| node.set_description(texts().has_changes));
            let ground = Rect::from_min_size(at, label.size()).expand2(vec2(3.0, 1.0));
            ui.painter().rect_filled(ground, 2.0, palette.highlight);
        }

        let colour = if is_selected && !node.is_marked { palette.accent } else { palette.text };
        ui.painter().galley(at, label, colour);

        if is_cut {
            response.clone().on_hover_text(&node.label);
        }

        // ----------------------------------------------------------------
        // The arrow opens and closes; the rest of the row selects
        // ----------------------------------------------------------------

        let has_children = !node.children.is_empty();
        let on_arrow = response.interact_pointer_pos().is_some_and(|at| at.x <= arrow.right());

        if has_children && (response.double_clicked() || (response.clicked() && on_arrow)) {
            Some(Click::Toggle)
        } else if response.clicked() {
            Some(Click::Select)
        } else {
            None
        }
    }
}

enum Click {
    Select,
    Toggle,
}

/// The nodes from the top down to the one named `key`, that one included.
pub fn path_to<'a, K: PartialEq>(nodes: &'a [Node<K>], key: &K) -> Option<Vec<&'a Node<K>>> {
    nodes.iter().find_map(|node| {
        if node.key == *key {
            return Some(vec![node]);
        }

        let mut path = path_to(&node.children, key)?;
        path.insert(0, node);
        Some(path)
    })
}

#[cfg(test)]
mod tests {
    use eframe::egui::{self, Key};
    use egui_kittest::Harness;
    use egui_kittest::kittest::Queryable;

    use super::*;
    use crate::theme::{DEFAULT_COLOUR, install};

    struct Example {
        nodes: Vec<Node<u32>>,
        tree: TreeState<u32>,
        selected: u32,
    }

    fn example<'a>(nodes: Vec<Node<u32>>, selected: u32) -> Harness<'a, Example> {
        let state = Example { nodes, tree: TreeState::default(), selected };

        Harness::builder()
            .with_size([300.0, 240.0])
            .with_context_setup(|context| install(context, DEFAULT_COLOUR))
            .build_ui_state(
                |ui: &mut egui::Ui, state: &mut Example| {
                    if let Some(key) = state.tree.show(ui, &state.nodes, &state.selected) {
                        state.selected = key;
                    }
                },
                state,
            )
    }

    fn house() -> Vec<Node<u32>> {
        let room = Node::new(3, icons::DEVICE, "Kitchen").with_children(vec![Node::new(4, icons::DEVICE, "Dimmer")]);
        let floor = Node::new(2, icons::DEVICE, "Ground floor").with_children(vec![room]);

        vec![Node::new(1, icons::DEVICE, "House").with_children(vec![floor]), Node::new(5, icons::DEVICE, "Garage")]
    }

    #[test]
    fn the_arrow_keys_walk_through_the_tree() {
        let mut harness = example(house(), 5);
        harness.run();
        harness.get_by_label("House").click();
        harness.run();
        assert_eq!(harness.state().selected, 1);

        // Right opens the node, and does not move on.
        harness.key_press(Key::ArrowRight);
        harness.run();
        assert_eq!(harness.state().selected, 1);

        harness.key_press(Key::ArrowDown);
        harness.run();
        assert_eq!(harness.state().selected, 2);

        // The floor is closed, so left goes to the house; the next closes it.
        harness.key_press(Key::ArrowLeft);
        harness.run();
        assert_eq!(harness.state().selected, 1);

        harness.key_press(Key::ArrowLeft);
        harness.run();
        assert!(harness.query_by_label("Ground floor").is_none());
    }

    #[test]
    fn revealing_a_node_opens_what_it_is_in() {
        let mut harness = example(house(), 4);
        harness.run();
        assert!(harness.query_by_label("Dimmer").is_none());

        let Example { nodes, tree, .. } = harness.state_mut();
        tree.reveal(nodes, &4);
        harness.run();

        assert!(harness.query_by_label("Dimmer").is_some());
    }

    #[test]
    fn a_long_tree_draws_the_rows_in_sight_and_scrolls_to_the_revealed_one() {
        let nodes = (0..5000).map(|number| Node::new(number, icons::DEVICE, format!("Node {number}"))).collect();
        let mut harness = example(nodes, 4000);
        harness.run();

        let drawn = harness.query_all_by_role(accesskit::Role::TreeItem).count();
        assert!((5..20).contains(&drawn), "{drawn} rows drawn");
        assert!(harness.query_by_label("Node 4000").is_none());

        let Example { nodes, tree, .. } = harness.state_mut();
        tree.reveal(nodes, &4000);
        harness.run();

        assert!(harness.query_by_label("Node 4000").is_some());
    }
}
