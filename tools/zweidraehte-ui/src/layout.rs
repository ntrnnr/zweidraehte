//! How the panes of a project, or of the monitor, divide the window among
//! themselves.
//!
//! Any pane can be split, below or beside, and each half again. That makes a
//! tree: a leaf is a pane, and everything else is a line between two halves.

use eframe::egui::{Rect, pos2};
use serde::{Deserialize, Serialize};

/// Names a pane for as long as it is open. Numbers are not used again.
pub type PaneId = usize;

/// Where the second half of a split goes.
///
/// Exhaustive by design: a window has these two directions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    Below,
    Beside,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum Node {
    Pane(PaneId),
    Split { direction: Direction, share: f32, halves: Box<[Node; 2]> },
}

/// The line between two halves, as it is to be drawn.
#[derive(Debug, Clone, PartialEq)]
pub struct Divider {
    /// The way to the split from the top: for each step, which half.
    path: Vec<usize>,
    pub direction: Direction,
    pub area: Rect,
    /// The length that both halves share.
    length: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Layout {
    root: Node,
}

/// The width of the line between two panes, which can be dragged.
pub const SPLITTER: f32 = 4.0;

/// Neither half gets smaller than this part of the whole.
const SMALLEST_SHARE: f32 = 0.1;

impl Layout {
    pub const fn new(pane: PaneId) -> Self {
        Self { root: Node::Pane(pane) }
    }

    /// All panes, from the top left to the bottom right.
    pub fn panes(&self) -> Vec<PaneId> {
        fn collect(node: &Node, panes: &mut Vec<PaneId>) {
            match node {
                Node::Pane(pane) => panes.push(*pane),
                Node::Split { halves, .. } => halves.iter().for_each(|half| collect(half, panes)),
            }
        }

        let mut panes = Vec::new();
        collect(&self.root, &mut panes);
        panes
    }

    /// Give `share` of the room of `pane` to itself and the rest to `new`.
    pub fn split(&mut self, pane: PaneId, direction: Direction, share: f32, new: PaneId) {
        fn split(node: &mut Node, pane: PaneId, direction: Direction, share: f32, new: PaneId) {
            match node {
                Node::Pane(found) if *found == pane => {
                    let halves = Box::new([Node::Pane(pane), Node::Pane(new)]);
                    *node = Node::Split { direction, share, halves };
                }
                Node::Pane(_) => {}
                Node::Split { halves, .. } => {
                    halves.iter_mut().for_each(|half| split(half, pane, direction, share, new));
                }
            }
        }

        split(&mut self.root, pane, direction, share, new);
    }

    /// Give `share` of the whole room to `new`, above everything else.
    pub fn put_above(&mut self, new: PaneId, share: f32) {
        let others = std::mem::replace(&mut self.root, Node::Pane(new));
        let halves = Box::new([Node::Pane(new), others]);

        self.root = Node::Split { direction: Direction::Below, share, halves };
    }

    /// Give `share` of the whole room to `new`, below everything else.
    pub fn put_below(&mut self, new: PaneId, share: f32) {
        let others = std::mem::replace(&mut self.root, Node::Pane(new));
        let halves = Box::new([others, Node::Pane(new)]);

        self.root = Node::Split { direction: Direction::Below, share: 1.0 - share, halves };
    }

    /// Whether every share leaves room for both halves. One that was stored can
    /// be anything.
    pub fn is_sound(&self) -> bool {
        fn is_sound(node: &Node) -> bool {
            match node {
                Node::Pane(_) => true,
                Node::Split { share, halves, .. } => {
                    (SMALLEST_SHARE..=1.0 - SMALLEST_SHARE).contains(share) && halves.iter().all(is_sound)
                }
            }
        }

        is_sound(&self.root)
    }

    /// Take `pane` out; what stood on the other side of its line gets the
    /// room. The last pane stays.
    pub fn close(&mut self, pane: PaneId) {
        fn close(node: &mut Node, pane: PaneId) {
            let Node::Split { halves, .. } = node else { return };

            match halves.iter().position(|half| matches!(half, Node::Pane(found) if *found == pane)) {
                Some(closed) => {
                    let other = std::mem::replace(&mut halves[1 - closed], Node::Pane(pane));
                    *node = other;
                }
                None => halves.iter_mut().for_each(|half| close(half, pane)),
            }
        }

        close(&mut self.root, pane);
    }

    /// Where every pane goes in `area`, and the lines between them.
    pub fn arrange(&self, area: Rect) -> (Vec<(PaneId, Rect)>, Vec<Divider>) {
        fn arrange(
            node: &Node,
            area: Rect,
            path: &mut Vec<usize>,
            panes: &mut Vec<(PaneId, Rect)>,
            dividers: &mut Vec<Divider>,
        ) {
            let (direction, share, halves) = match node {
                Node::Pane(pane) => return panes.push((*pane, area)),
                Node::Split { direction, share, halves } => (*direction, *share, halves),
            };

            let length = match direction {
                Direction::Below => area.height(),
                Direction::Beside => area.width(),
            };
            let first = ((length - SPLITTER) * share).round();

            let (areas, line) = match direction {
                Direction::Below => {
                    let y = area.top() + first;
                    let line = Rect::from_min_max(pos2(area.left(), y), pos2(area.right(), y + SPLITTER));

                    ([area.with_max_y(y), area.with_min_y(y + SPLITTER)], line)
                }
                Direction::Beside => {
                    let x = area.left() + first;
                    let line = Rect::from_min_max(pos2(x, area.top()), pos2(x + SPLITTER, area.bottom()));

                    ([area.with_max_x(x), area.with_min_x(x + SPLITTER)], line)
                }
            };
            dividers.push(Divider { path: path.clone(), direction, area: line, length });

            for (half, (node, area)) in halves.iter().zip(areas).enumerate() {
                path.push(half);
                arrange(node, area, path, panes, dividers);
                path.pop();
            }
        }

        let (mut panes, mut dividers) = (Vec::new(), Vec::new());
        arrange(&self.root, area, &mut Vec::new(), &mut panes, &mut dividers);
        (panes, dividers)
    }

    /// Move a line by `distance` points, right or down.
    pub fn drag(&mut self, divider: &Divider, distance: f32) {
        let mut node = &mut self.root;

        for &half in &divider.path {
            let Node::Split { halves, .. } = node else { return };
            node = &mut halves[half];
        }

        if let Node::Split { share, .. } = node {
            *share = (*share + distance / divider.length.max(1.0)).clamp(SMALLEST_SHARE, 1.0 - SMALLEST_SHARE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Rect = Rect { min: pos2(0.0, 0.0), max: pos2(1004.0, 804.0) };

    /// Pane 0 at the top, and below it 1 with 2 to its right.
    fn three_panes() -> Layout {
        let mut layout = Layout::new(0);
        layout.split(0, Direction::Below, 0.5, 1);
        layout.split(1, Direction::Beside, 0.5, 2);
        layout
    }

    #[test]
    fn splits_can_be_nested_in_both_directions() {
        let (panes, dividers) = three_panes().arrange(WINDOW);

        assert_eq!(panes, [
            (0, Rect::from_min_max(pos2(0.0, 0.0), pos2(1004.0, 400.0))),
            (1, Rect::from_min_max(pos2(0.0, 404.0), pos2(500.0, 804.0))),
            (2, Rect::from_min_max(pos2(504.0, 404.0), pos2(1004.0, 804.0))),
        ]);
        assert_eq!(dividers.len(), 2);
    }

    #[test]
    fn a_pane_can_go_above_all_others() {
        let mut layout = three_panes();
        layout.put_above(3, 0.5);
        assert_eq!(layout.panes(), [3, 0, 1, 2]);

        let (panes, _) = layout.arrange(WINDOW);
        assert_eq!(panes[0].1, Rect::from_min_max(pos2(0.0, 0.0), pos2(1004.0, 400.0)));
        layout.close(3);
        assert_eq!(layout.arrange(WINDOW), three_panes().arrange(WINDOW), "nothing else has moved");
    }

    #[test]
    fn a_pane_can_go_below_all_others() {
        let mut layout = three_panes();
        layout.put_below(3, 0.25);
        assert_eq!(layout.panes(), [0, 1, 2, 3]);

        let (panes, _) = layout.arrange(WINDOW);
        assert_eq!(panes[3].1, Rect::from_min_max(pos2(0.0, 604.0), pos2(1004.0, 804.0)));
    }

    #[test]
    fn a_closed_pane_leaves_its_room_to_the_other_half() {
        let mut layout = three_panes();
        layout.close(0);
        assert_eq!(layout.panes(), [1, 2]);
        assert_eq!(layout.arrange(WINDOW).0[0].1.height(), WINDOW.height());

        layout.close(2);
        layout.close(1);
        assert_eq!(layout.panes(), [1], "the last pane stays");
    }

    #[test]
    fn dragging_a_line_moves_that_line_alone_and_stops_before_the_edge() {
        let mut layout = three_panes();
        let (_, dividers) = layout.arrange(WINDOW);

        layout.drag(&dividers[1], 100.4);
        let (panes, _) = layout.arrange(WINDOW);
        assert_eq!(panes[0].1.height(), 400.0);
        assert_eq!(panes[1].1.width(), 600.0);

        layout.drag(&dividers[1], 5000.0);
        assert!(layout.arrange(WINDOW).0[2].1.width() >= 99.0);
    }
}
