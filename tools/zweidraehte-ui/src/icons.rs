//! The icons, named by what they stand for here.
//!
//! They are glyphs of the Phosphor icon font (MIT), so they are text: they
//! take the colour and the size of the text they stand in.

use egui_phosphor::regular;
use zweidraehte_project::SpaceKind;

pub const HOME: &str = regular::HOUSE;
pub const PROJECT: &str = regular::BUILDINGS;
pub const OPEN: &str = regular::FOLDER_OPEN;
pub const CLOSE: &str = regular::X;
pub const FORGET: &str = regular::X;
pub const SEARCH: &str = regular::MAGNIFYING_GLASS;
pub const PROBLEM: &str = regular::WARNING_CIRCLE;

pub const BACK: &str = regular::ARROW_LEFT;
pub const FORWARD: &str = regular::ARROW_RIGHT;
pub const EXPAND: &str = regular::CARET_RIGHT;
pub const COLLAPSE: &str = regular::CARET_DOWN;
pub const ASCENDING: &str = regular::CARET_UP;
pub const DESCENDING: &str = regular::CARET_DOWN;
pub const SPLIT: &str = regular::ROWS;
pub const PROPERTIES: &str = regular::INFO;
pub const CONNECTION: &str = regular::PLUGS_CONNECTED;

pub const FOLLOW_SYSTEM: &str = regular::CIRCLE_HALF;
pub const LIGHT: &str = regular::SUN;
pub const DARK: &str = regular::MOON;

pub const BUILDING: &str = regular::BUILDINGS;
pub const TOPOLOGY: &str = regular::TREE_STRUCTURE;
pub const GROUP_ADDRESS: &str = regular::SQUARES_FOUR;
pub const SEARCH_FOLDER: &str = regular::FOLDER_SIMPLE;
pub const AREA: &str = regular::STACK;
pub const LINE: &str = regular::GRAPH;
pub const SEGMENT: &str = regular::PATH;
pub const DEVICE: &str = regular::CPU;
pub const COUPLER: &str = regular::ARROWS_LEFT_RIGHT;
pub const LINK: &str = regular::LINK;
pub const SECURED: &str = regular::SHIELD_CHECK;

pub const fn space(kind: SpaceKind) -> &'static str {
    match kind {
        SpaceKind::Building => regular::BUILDING,
        SpaceKind::BuildingPart => regular::BUILDINGS,
        SpaceKind::Floor => regular::STACK,
        SpaceKind::Room => regular::DOOR,
        SpaceKind::DistributionBoard => regular::LIGHTNING,
        SpaceKind::Stairway => regular::STAIRS,
        SpaceKind::Corridor => regular::PATH,
        SpaceKind::Area | SpaceKind::Segment => regular::SQUARES_FOUR,
        SpaceKind::Ground => regular::TREE,
    }
}
