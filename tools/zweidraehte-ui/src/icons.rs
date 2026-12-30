//! The icons, named by what they stand for here.
//!
//! They are glyphs of the Phosphor icon font (MIT), so they are text. Those
//! of buttons are plain strings, and take the colour of the text they stand
//! in. Those of things in a project are an [`Icon`], which has a colour of
//! its own: the same thing looks the same in trees, tables and tabs.

use eframe::egui::{FontFamily, RichText};
use egui_phosphor::{fill, regular};
use zweidraehte_project::SpaceKind;

use crate::theme::{Palette, Tint, filled_icon_family};

pub const ADD: &str = regular::PLUS;
pub const REMOVE: &str = regular::MINUS;
pub const DELETE: &str = regular::TRASH;
pub const UNLINK: &str = regular::LINK_BREAK;
pub const HOME: &str = regular::HOUSE;
pub const OPEN: &str = regular::FOLDER_OPEN;
pub const CLOSE: &str = regular::X;
pub const FORGET: &str = regular::X;
pub const SEARCH: &str = regular::MAGNIFYING_GLASS;
pub const PROBLEM: &str = regular::WARNING_CIRCLE;

pub const BACK: &str = regular::ARROW_LEFT;
pub const FORWARD: &str = regular::ARROW_RIGHT;
/// Between what something was and what it will be.
pub const BECOMES: &str = regular::ARROW_RIGHT;
pub const UNDO: &str = regular::ARROW_U_UP_LEFT;
pub const REDO: &str = regular::ARROW_U_UP_RIGHT;
pub const SAVE: &str = regular::FLOPPY_DISK;
pub const HIGHLIGHT: &str = regular::HIGHLIGHTER;
pub const RESET: &str = regular::ARROW_COUNTER_CLOCKWISE;
pub const RELOAD: &str = regular::ARROWS_CLOCKWISE;
pub const EXPERT: &str = regular::BUG;
pub const LANGUAGE: &str = regular::TRANSLATE;
pub const APPEARANCE: &str = regular::PALETTE;
pub const EXPAND: &str = regular::CARET_RIGHT;
/// Brings back what is hidden at the right edge.
pub const SHOW_AT_RIGHT: &str = regular::CARET_LEFT;
pub const COLLAPSE: &str = regular::CARET_DOWN;
pub const SECURITY: &str = regular::SHIELD;
pub const ASCENDING: &str = regular::CARET_UP;
pub const DESCENDING: &str = regular::CARET_DOWN;
pub const SPLIT_BELOW: &str = regular::SQUARE_SPLIT_VERTICAL;
pub const SPLIT_BESIDE: &str = regular::SQUARE_SPLIT_HORIZONTAL;
pub const SINGLE_PANE: &str = regular::SQUARE;
pub const PROPERTIES: &str = regular::FILE_TEXT;
pub const SETTINGS: &str = regular::GEAR;
pub const COMMENT: &str = regular::CHAT_TEXT;
pub const INFORMATION: &str = regular::INFO;
pub const NETWORK: &str = regular::NETWORK;
pub const KEY: &str = regular::KEY;
pub const PASTE: &str = regular::CLIPBOARD_TEXT;
pub const IMAGE: &str = regular::QR_CODE;
pub const CERTIFICATE_BUTTON: &str = regular::CERTIFICATE;
pub const REVEAL: &str = regular::EYE;
pub const HIDE: &str = regular::EYE_SLASH;
pub const COPY: &str = regular::COPY;
pub const ENTER: &str = regular::PENCIL_SIMPLE;
pub const FILL: &str = regular::MAGIC_WAND;
pub const IMPORT: &str = regular::DOWNLOAD_SIMPLE;
pub const EXPORT: &str = regular::UPLOAD_SIMPLE;
pub const SEND: &str = regular::PAPER_PLANE_TILT;
pub const CONNECTION: &str = regular::PLUGS_CONNECTED;

pub const OPERATIONS: &str = regular::LIST_CHECKS;
pub const PROGRAM_DEVICE: &str = regular::DOWNLOAD;
pub const UNLOAD_DEVICE: &str = regular::UPLOAD;
pub const COMPARE: &str = regular::GIT_DIFF;
pub const READ_DEVICE: &str = regular::SLIDERS_HORIZONTAL;
pub const READ: &str = regular::BOOK_OPEN;
pub const WRITE: &str = regular::PENCIL_SIMPLE;
pub const CALL: &str = regular::PLAY;
pub const PROGRAMMING_MODE: &str = regular::LIGHTBULB;
pub const MEASURE: &str = regular::GAUGE;
pub const RESTART: &str = regular::POWER;
pub const QUEUED: &str = regular::HOURGLASS;
pub const STOP: &str = regular::STOP_CIRCLE;
pub const RUNNING: &str = regular::PLAY;
pub const ASKS: &str = regular::HAND_POINTING;
pub const SUCCEEDED: &str = regular::CHECK_CIRCLE;

pub const FOLLOW_SYSTEM: &str = regular::CIRCLE_HALF;
pub const LIGHT: &str = regular::SUN;
pub const DARK: &str = regular::MOON;

// ================================================================================
// Things in a project
// ================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Icon {
    pub glyph: &'static str,
    is_filled: bool,
    pub tint: Tint,
}

impl Icon {
    const fn outline(glyph: &'static str, tint: Tint) -> Self {
        Self { glyph, is_filled: false, tint }
    }

    const fn filled(glyph: &'static str, tint: Tint) -> Self {
        Self { glyph, is_filled: true, tint }
    }

    pub fn family(self) -> FontFamily {
        if self.is_filled { filled_icon_family() } else { FontFamily::Proportional }
    }

    /// The icon as text of the given size, in its colour.
    pub fn text(self, palette: &Palette, size: f32) -> RichText {
        RichText::new(self.glyph).family(self.family()).size(size).color(palette.tint(self.tint))
    }
}

pub const PROJECT: Icon = Icon::filled(fill::BUILDINGS, Tint::Slate);
pub const BUILDINGS: Icon = Icon::filled(fill::BUILDINGS, Tint::Slate);
pub const TOPOLOGY: Icon = Icon::outline(regular::TREE_STRUCTURE, Tint::Blue);
pub const GROUP_ADDRESSES: Icon = Icon::outline(regular::SQUARES_FOUR, Tint::Blue);
pub const MONITOR: Icon = Icon::outline(regular::PULSE, Tint::Green);
pub const CATALOG: Icon = Icon::filled(fill::BOOK_OPEN, Tint::Brown);
pub const SEARCH_FOLDER: Icon = Icon::filled(fill::FOLDER, Tint::Amber);

pub const AREA: Icon = Icon::outline(regular::TREE_STRUCTURE, Tint::Blue);
pub const LINE: Icon = Icon::outline(regular::TREE_STRUCTURE, Tint::Green);
pub const SEGMENT: Icon = Icon::outline(regular::PATH, Tint::Green);
pub const DEVICE: Icon = Icon::outline(regular::CPU, Tint::Green);
pub const COUPLER: Icon = Icon::outline(regular::CPU, Tint::Blue);

pub const MANUFACTURER: Icon = Icon::filled(fill::FACTORY, Tint::Slate);
pub const CATALOG_SECTION: Icon = Icon::filled(fill::FOLDER, Tint::Amber);
pub const PRODUCT: Icon = Icon::outline(regular::CPU, Tint::Slate);
/// A product that no device can be made of.
pub const UNUSABLE_PRODUCT: Icon = Icon::outline(regular::PROHIBIT, Tint::Slate);

/// The three levels of a group address each have a colour.
pub const MAIN_GROUP: Icon = Icon::outline(regular::SQUARES_FOUR, Tint::Violet);
pub const MIDDLE_GROUP: Icon = Icon::outline(regular::SQUARES_FOUR, Tint::Green);
pub const NET: Icon = Icon::outline(regular::SQUARES_FOUR, Tint::Red);

pub const FUNCTION: Icon = Icon::filled(fill::LIGHTBULB, Tint::Amber);
pub const TRADE: Icon = Icon::filled(fill::WRENCH, Tint::Brown);
/// A tunnel or another way for a computer onto the bus.
pub const INTERFACE: Icon = Icon::outline(regular::PLUGS, Tint::Blue);
pub const TASK: Icon = Icon::outline(regular::SQUARE, Tint::Slate);
pub const DONE_TASK: Icon = Icon::filled(fill::CHECK_SQUARE, Tint::Green);

pub const PARAMETERS: Icon = Icon::outline(regular::SLIDERS_HORIZONTAL, Tint::Blue);
pub const PARAMETER_GROUP: Icon = Icon::filled(fill::FOLDER, Tint::Slate);
pub const PARAMETER_PAGE: Icon = Icon::outline(regular::SLIDERS_HORIZONTAL, Tint::Blue);
pub const OBJECT: Icon = Icon::outline(regular::ARROWS_LEFT_RIGHT, Tint::Blue);
/// An object that is linked and not there.
pub const LOST_OBJECT: Icon = Icon::outline(regular::WARNING_CIRCLE, Tint::Amber);
/// What a device says of itself.
pub const OVERVIEW: Icon = Icon::outline(regular::IDENTIFICATION_CARD, Tint::Green);
pub const PROPERTY_LIST: Icon = Icon::outline(regular::LIST_BULLETS, Tint::Blue);
pub const DEVICE_SEARCH: Icon = Icon::outline(regular::MAGNIFYING_GLASS, Tint::Violet);
pub const MEMORY: Icon = Icon::outline(regular::MEMORY, Tint::Slate);
pub const TABLE: Icon = Icon::outline(regular::TABLE, Tint::Violet);
pub const PROGRAM: Icon = Icon::outline(regular::BINARY, Tint::Slate);
pub const POINTER: Icon = Icon::outline(regular::ARROW_ELBOW_DOWN_RIGHT, Tint::Green);
pub const PROCEDURE: Icon = Icon::outline(regular::LIST_NUMBERS, Tint::Brown);
/// A part that a device holds as the project says it.
pub const LOADED: Icon = Icon::outline(regular::CHECK, Tint::Green);
pub const NOT_LOADED: Icon = Icon::outline(regular::MINUS, Tint::Slate);
/// Whether it does is not known.
pub const NOT_KNOWN: Icon = Icon::outline(regular::QUESTION, Tint::Slate);
/// A flag that is set.
pub const ON: Icon = Icon::outline(regular::CHECK, Tint::Slate);
pub const LINK: Icon = Icon::outline(regular::ARROWS_LEFT_RIGHT, Tint::Blue);
pub const CERTIFICATE: Icon = Icon::filled(fill::CERTIFICATE, Tint::Amber);
pub const KEYRING: Icon = Icon::outline(regular::KEY, Tint::Amber);
pub const ACCESS_KEYS: Icon = Icon::outline(regular::LOCK_KEY, Tint::Slate);
pub const IP_SECURITY: Icon = Icon::outline(regular::PLUGS, Tint::Violet);
pub const SECURED: Icon = Icon::filled(fill::SHIELD_CHECK, Tint::Slate);

pub const fn space(kind: SpaceKind) -> Icon {
    match kind {
        SpaceKind::Building => Icon::filled(fill::BUILDING, Tint::Slate),
        SpaceKind::BuildingPart => Icon::filled(fill::BUILDINGS, Tint::Slate),
        SpaceKind::Floor => Icon::filled(fill::STACK, Tint::Green),
        SpaceKind::Room => Icon::filled(fill::DOOR, Tint::Brown),
        SpaceKind::DistributionBoard => Icon::filled(fill::LIGHTNING, Tint::Amber),
        SpaceKind::Stairway => Icon::outline(regular::STAIRS, Tint::Slate),
        SpaceKind::Corridor => Icon::outline(regular::PATH, Tint::Brown),
        SpaceKind::Area | SpaceKind::Segment => Icon::outline(regular::SQUARES_FOUR, Tint::Violet),
        SpaceKind::Ground => Icon::filled(fill::TREE, Tint::Green),
    }
}
