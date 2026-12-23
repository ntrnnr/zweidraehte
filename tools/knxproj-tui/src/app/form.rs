//! The parameter pages of the shown product as rows of the terminal: which
//! pages the sidebar lists, and what the selected one holds.

use std::collections::HashSet;

use unicode_width::UnicodeWidthStr;
use zweidraehte_ets_files::Device;
pub use zweidraehte_ets_files::runtime::presentation::{
    ContentItem, NodeType, ParameterTable, ParameterTableCell, ParameterTableColumn, ParameterTableRow,
    TreeBuilderVisitor, VisibleNodeType, VisibleTreeNode, WidgetType,
};
use zweidraehte_ets_files::runtime::presentation::{FormNode, FormPresentation};

use super::NavigationState;

/// A node in the sidebar tree (for Parameters tab).
#[derive(Debug, Clone)]
pub struct TreeNode {
    /// Unique ID for selection
    pub id: String,
    /// Display name
    pub name: String,
    /// Nesting depth (0 = root)
    pub depth: usize,
    /// Whether this node is expanded
    pub expanded: bool,
    /// Whether this node has children
    pub has_children: bool,
    /// Node type for content loading
    pub node_type: NodeType,
}

impl TreeNode {
    /// Group headers — the main groups (channels, the
    /// device-settings block): never selectable, never a page of
    /// their own; only the sub-pages below them carry settings.
    pub fn is_group(&self) -> bool {
        matches!(self.node_type, NodeType::DeviceSettings | NodeType::Channel(_))
    }
}

trait TerminalWidgetWidth {
    fn display_width(&self, suffix: &str) -> usize;
}

impl TerminalWidgetWidth for WidgetType {
    fn display_width(&self, suffix: &str) -> usize {
        match self {
            WidgetType::Dropdown { options, .. } => {
                options.iter().map(|(_, text)| UnicodeWidthStr::width(text.as_str())).max().unwrap_or(1) + 4
            }
            WidgetType::Number { value, .. } => value.to_string().len() + UnicodeWidthStr::width(suffix) + 3,
            WidgetType::Float { value, .. } => value.to_string().len() + UnicodeWidthStr::width(suffix) + 3,
            WidgetType::Text { value } => UnicodeWidthStr::width(value.as_str()) + 2,
            WidgetType::ReadOnly { value } => {
                UnicodeWidthStr::width(value.as_str()) + UnicodeWidthStr::width(suffix) + 1
            }
        }
    }
}

trait TerminalContentWidth {
    fn label_width(&self) -> Option<usize>;
    fn value_width(&self) -> Option<usize>;
}

impl TerminalContentWidth for ContentItem {
    fn label_width(&self) -> Option<usize> {
        match self {
            ContentItem::Parameter { text, .. } | ContentItem::Picture { text: Some(text), .. } => {
                text.lines().map(UnicodeWidthStr::width).max()
            }
            ContentItem::CommObject { name, .. } => Some(UnicodeWidthStr::width(name.as_str()) + 2),
            ContentItem::Separator { .. } | ContentItem::Picture { text: None, .. } | ContentItem::Table(_) => None,
        }
    }

    fn value_width(&self) -> Option<usize> {
        match self {
            ContentItem::Parameter { suffix, widget, .. } => {
                Some(widget.display_width(suffix.as_deref().unwrap_or("")))
            }
            ContentItem::CommObject { function, dpt, .. } => {
                let dpt_width = if dpt.is_empty() { 0 } else { UnicodeWidthStr::width(dpt.as_str()) + 3 };
                Some(UnicodeWidthStr::width(function.as_str()) + dpt_width)
            }
            // Keep a useful value area for the image even when its label is long.
            ContentItem::Picture { .. } => Some(24),
            ContentItem::Separator { .. } | ContentItem::Table(_) => None,
        }
    }
}

/// The page tree and the selected page. Both are derived from the product
/// and built again after an edit of it.
#[derive(Default)]
pub struct FormView {
    pub tree_nodes: Vec<TreeNode>,
    pub content_items: Vec<ContentItem>,
    /// Natural terminal-cell width of the widest label on the current page.
    pub content_label_width: usize,
    /// Natural terminal-cell width of the widest value on the current page.
    pub content_value_width: usize,
    /// The tree row [`Self::content_items`] belongs to; `None` where they
    /// are stale.
    page: Option<usize>,
}

impl FormView {
    pub(super) fn rebuild_tree(&mut self, device: &Device, navigation: &mut NavigationState) {
        self.page = None;
        self.tree_nodes.clear();

        let nodes = FormPresentation::new(device).tree();
        self.flatten_form_nodes(&nodes, 0, &navigation.expanded_nodes);
        self.snap_selection_to_page(navigation);
    }

    fn flatten_form_nodes(&mut self, nodes: &[FormNode], depth: usize, expanded: &HashSet<String>) {
        for node in nodes {
            // Top-level groups are permanent headers. Nested pages keep the
            // same expansion and cursor behavior as before the shared projection.
            let is_expanded = depth == 0 || expanded.contains(&node.id);
            self.tree_nodes.push(TreeNode {
                id: node.id.clone(),
                name: node.name.clone(),
                depth,
                expanded: is_expanded,
                has_children: !node.children.is_empty(),
                node_type: node.node_type.clone(),
            });
            if is_expanded {
                self.flatten_form_nodes(&node.children, depth + 1, expanded);
            }
        }
    }

    /// Move `selected_tree_idx` onto the nearest selectable page —
    /// forward first, then backward; a tree of nothing but headers
    /// leaves it at 0 with no content.
    fn snap_selection_to_page(&self, navigation: &mut NavigationState) {
        if self.tree_nodes.get(navigation.selected_tree_idx).is_some_and(|n| !n.is_group()) {
            return;
        }
        let forward = self.tree_nodes.iter().skip(navigation.selected_tree_idx).position(|n| !n.is_group());
        let index = match forward {
            Some(offset) => Some(navigation.selected_tree_idx + offset),
            None => self.tree_nodes.iter().rposition(|n| !n.is_group()),
        };
        navigation.selected_tree_idx = index.unwrap_or(0);
    }

    pub(super) fn ensure_content(&mut self, device: &Device, selected_tree_idx: usize) {
        if self.page != Some(selected_tree_idx) {
            self.rebuild_content(device, selected_tree_idx);
        }
    }

    pub(super) fn rebuild_content(&mut self, device: &Device, selected_tree_idx: usize) {
        self.page = Some(selected_tree_idx);
        self.content_items = match self.tree_nodes.get(selected_tree_idx) {
            Some(node) => FormPresentation::new(device).page(&node.node_type),
            None => Vec::new(),
        };
        self.content_label_width = self.content_items.iter().filter_map(ContentItem::label_width).max().unwrap_or(0);
        self.content_value_width = self.content_items.iter().filter_map(ContentItem::value_width).max().unwrap_or(0);
    }
}
