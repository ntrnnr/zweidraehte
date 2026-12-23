//! The colours of the light and the dark theme, and how egui takes them on.
//!
//! Widgets never name a colour of their own. They ask for the [`Palette`] of
//! the theme that is shown and use the token that says what the colour is
//! for.
//!
//! The user chooses one colour. The title bar, the selection, links and the
//! focused pane take theirs from it, each shifted as far as the text on it
//! needs. Everything else stays a neutral grey, and icons keep the colours
//! that say what they stand for, so any choice gives a window that can be
//! read.

use std::sync::Arc;

use eframe::egui::style::WidgetVisuals;
use eframe::egui::{
    Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Id, Margin, RichText, Stroke, Style,
    TextStyle, Theme, Ui, Visuals, vec2,
};
use egui_phosphor::Variant;

/// The green of KNX, which the window starts with.
pub const DEFAULT_COLOUR: Color32 = Color32::from_rgb(0x43, 0x97, 0x3F);

/// The colours offered beside the picker. Their names are texts.
pub const COLOURS: [Color32; 7] = [
    DEFAULT_COLOUR,
    Color32::from_rgb(0x1F, 0x6F, 0xD0),
    Color32::from_rgb(0x0F, 0x8A, 0x8A),
    Color32::from_rgb(0x74, 0x50, 0xC8),
    Color32::from_rgb(0xC6, 0x3A, 0x3A),
    Color32::from_rgb(0xE0, 0x7B, 0x1A),
    Color32::from_rgb(0x5A, 0x62, 0x6E),
];

/// What the colours of one theme are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    /// The bar with the project tabs.
    pub title: Color32,
    /// A tab in that bar that is not in front.
    pub title_tab: Color32,
    /// Text and icons on both of these.
    pub on_title: Color32,

    /// Bars and panes around the content: toolbar, headers, properties.
    pub panel: Color32,
    /// Behind the tabs of a pane, so that the active one stands out.
    pub strip: Color32,
    /// Behind trees, tables and input fields.
    pub surface: Color32,
    /// Every other row of a table.
    pub stripe: Color32,
    /// Under the pointer.
    pub hovered: Color32,
    /// The selected row of a tree or a table, and a button that is on.
    pub selected: Color32,
    /// What is highlighted on request. It is yellow whatever the colour.
    pub highlight: Color32,
    /// Between panes, and around input fields.
    pub border: Color32,

    pub text: Color32,
    /// Text that explains other text, and icons of buttons.
    pub text_weak: Color32,

    /// Links and the focused pane.
    pub accent: Color32,

    pub warning: Color32,
    pub error: Color32,

    tints: Tints,
}

/// The colours of the icons, apart from the chosen colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Tints {
    amber: Color32,
    blue: Color32,
    violet: Color32,
    green: Color32,
    red: Color32,
    brown: Color32,
    slate: Color32,
}

/// The colour of an icon, by name, so that both themes can have their own.
///
/// Exhaustive by design: the palette has a colour for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tint {
    Amber,
    Blue,
    Violet,
    Green,
    Red,
    Brown,
    Slate,
}

const LIGHT_TINTS: Tints = Tints {
    amber: Color32::from_rgb(0xDB, 0x9A, 0x26),
    blue: Color32::from_rgb(0x1D, 0x62, 0xC4),
    violet: Color32::from_rgb(0x52, 0x43, 0xE0),
    green: Color32::from_rgb(0x1F, 0x86, 0x3A),
    red: Color32::from_rgb(0xD6, 0x33, 0x2E),
    brown: Color32::from_rgb(0x9A, 0x5F, 0x36),
    slate: Color32::from_rgb(0x5F, 0x74, 0x92),
};

const DARK_TINTS: Tints = Tints {
    amber: Color32::from_rgb(0xEB, 0xB6, 0x54),
    blue: Color32::from_rgb(0x6C, 0xAB, 0xF7),
    violet: Color32::from_rgb(0x9F, 0x95, 0xFF),
    green: Color32::from_rgb(0x5F, 0xC9, 0x78),
    red: Color32::from_rgb(0xF4, 0x7A, 0x72),
    brown: Color32::from_rgb(0xD0, 0x9A, 0x70),
    slate: Color32::from_rgb(0x9A, 0xAE, 0xCB),
};

/// The contrast text of normal size has to have, by the WCAG 2.
const READABLE: f32 = 4.5;

/// The contrast it asks of large and bold text. The title bar has only a few
/// short labels, nearly all of them bold, and settles for this: with more, the
/// colour the user chose would come out clearly darker than chosen.
const READABLE_IN_TITLE: f32 = 3.0;

impl Palette {
    /// The palette of `theme` for the colour the user chose.
    pub fn new(theme: Theme, colour: Color32) -> Self {
        let mut palette = match theme {
            Theme::Light => Self {
                panel: Color32::from_rgb(0xF4, 0xF4, 0xF5),
                strip: Color32::from_rgb(0xDF, 0xE1, 0xE4),
                surface: Color32::from_rgb(0xFF, 0xFF, 0xFF),
                stripe: Color32::from_rgb(0xF8, 0xF8, 0xF9),
                hovered: Color32::from_rgb(0xEA, 0xEC, 0xEF),
                border: Color32::from_rgb(0xCA, 0xCD, 0xD2),
                text: Color32::from_rgb(0x1B, 0x1E, 0x24),
                text_weak: Color32::from_rgb(0x52, 0x58, 0x63),
                warning: Color32::from_rgb(0x7E, 0x4A, 0x00),
                error: Color32::from_rgb(0xAD, 0x18, 0x18),
                selected: mix(Color32::WHITE, colour, 0.18),
                highlight: Color32::from_rgb(0xFF, 0xEE, 0xB0),
                tints: LIGHT_TINTS,
                ..Self::unset()
            },
            Theme::Dark => Self {
                panel: Color32::from_rgb(0x25, 0x27, 0x2B),
                strip: Color32::from_rgb(0x18, 0x1A, 0x1D),
                surface: Color32::from_rgb(0x1D, 0x1F, 0x22),
                stripe: Color32::from_rgb(0x22, 0x24, 0x28),
                hovered: Color32::from_rgb(0x30, 0x33, 0x39),
                border: Color32::from_rgb(0x3D, 0x41, 0x48),
                text: Color32::from_rgb(0xE6, 0xE8, 0xEB),
                text_weak: Color32::from_rgb(0xAE, 0xB3, 0xBC),
                warning: Color32::from_rgb(0xF0, 0xB1, 0x4A),
                error: Color32::from_rgb(0xFF, 0x96, 0x8C),
                selected: mix(Color32::from_rgb(0x1D, 0x1F, 0x22), colour, 0.28),
                highlight: Color32::from_rgb(0x4A, 0x3C, 0x12),
                tints: DARK_TINTS,
                ..Self::unset()
            },
        };

        // ----------------------------------------------------------------
        // The title bar
        // ----------------------------------------------------------------

        // In the dark theme the bar is toned down, so it is not the one
        // bright thing in the window.
        let title = if theme == Theme::Dark { mix(colour, Color32::BLACK, 0.5) } else { colour };
        let tab_of = |title| mix(title, Color32::WHITE, 0.1);

        // White text wherever a little darkening is enough for it. A bright
        // yellow would have to turn brown, and takes dark text as it is.
        let takes_white = contrast(tab_of(title), Color32::WHITE) >= 2.4;
        palette.on_title = if takes_white { Color32::WHITE } else { Color32::BLACK };
        let away_from_text = if takes_white { Color32::BLACK } else { Color32::WHITE };
        palette.title =
            shift_until(title, away_from_text, |title| contrast(tab_of(title), palette.on_title) >= READABLE_IN_TITLE);
        palette.title_tab = tab_of(palette.title);

        // ----------------------------------------------------------------
        // The selection, and text in the chosen colour
        // ----------------------------------------------------------------

        let (paper, ink) = match theme {
            Theme::Light => (Color32::WHITE, Color32::BLACK),
            Theme::Dark => (Color32::BLACK, Color32::WHITE),
        };

        // The selection gives way to the text on it, down to the weak one.
        palette.selected =
            shift_until(palette.selected, paper, |selected| contrast(selected, palette.text_weak) >= READABLE);
        palette.accent = shift_until(colour, ink, |accent| {
            palette.backgrounds().iter().all(|background| contrast(accent, *background) >= READABLE)
        });

        palette
    }

    /// What the constructor derives, before it did.
    const fn unset() -> Self {
        const NONE: Color32 = Color32::PLACEHOLDER;

        Self {
            title: NONE,
            title_tab: NONE,
            on_title: NONE,
            panel: NONE,
            strip: NONE,
            surface: NONE,
            stripe: NONE,
            hovered: NONE,
            selected: NONE,
            highlight: NONE,
            border: NONE,
            text: NONE,
            text_weak: NONE,
            accent: NONE,
            warning: NONE,
            error: NONE,
            tints: LIGHT_TINTS,
        }
    }

    /// Everything that text in the content may stand on.
    const fn backgrounds(&self) -> [Color32; 6] {
        [self.panel, self.strip, self.surface, self.stripe, self.hovered, self.selected]
    }

    /// The palette of the theme `ui` is drawn in.
    pub fn from_ui(ui: &Ui) -> Self {
        let palettes: Palettes = ui.data(|data| data.get_temp(palettes_id())).unwrap_or_default();

        if ui.visuals().dark_mode { palettes.dark } else { palettes.light }
    }

    /// The palette of the window, for what is drawn over it.
    pub fn from_context(context: &Context) -> Self {
        let palettes: Palettes = context.data(|data| data.get_temp(palettes_id())).unwrap_or_default();

        if context.global_style().visuals.dark_mode { palettes.dark } else { palettes.light }
    }

    pub fn border_stroke(&self) -> Stroke {
        Stroke::new(1.0, self.border)
    }

    pub const fn tint(&self, tint: Tint) -> Color32 {
        match tint {
            Tint::Amber => self.tints.amber,
            Tint::Blue => self.tints.blue,
            Tint::Violet => self.tints.violet,
            Tint::Green => self.tints.green,
            Tint::Red => self.tints.red,
            Tint::Brown => self.tints.brown,
            Tint::Slate => self.tints.slate,
        }
    }
}

/// Both palettes for the chosen colour. They are kept in the context, since
/// deriving them takes too long to do for every widget.
#[derive(Clone, Copy)]
struct Palettes {
    light: Palette,
    dark: Palette,
}

impl Palettes {
    fn new(colour: Color32) -> Self {
        Self { light: Palette::new(Theme::Light, colour), dark: Palette::new(Theme::Dark, colour) }
    }
}

impl Default for Palettes {
    fn default() -> Self {
        Self::new(DEFAULT_COLOUR)
    }
}

fn palettes_id() -> Id {
    Id::unique("zweidraehte palettes")
}

// ================================================================================
// Deriving colours
// ================================================================================

/// `share` of `other` in `colour`.
fn mix(colour: Color32, other: Color32, share: f32) -> Color32 {
    let channel = |from: u8, to: u8| (f32::from(from) + (f32::from(to) - f32::from(from)) * share).round() as u8;

    Color32::from_rgb(channel(colour.r(), other.r()), channel(colour.g(), other.g()), channel(colour.b(), other.b()))
}

/// `colour` moved towards `end` by no more than it takes to be `enough`.
fn shift_until(colour: Color32, end: Color32, enough: impl Fn(Color32) -> bool) -> Color32 {
    const STEPS: u8 = 50;

    (0..=STEPS).map(|step| mix(colour, end, f32::from(step) / f32::from(STEPS))).find(|c| enough(*c)).unwrap_or(end)
}

/// The contrast ratio of the WCAG 2: 1 for equal colours, 21 for black on
/// white.
fn contrast(first: Color32, second: Color32) -> f32 {
    let luminance = |colour: Color32| {
        let channel = |value: u8| {
            let value = f32::from(value) / 255.0;

            if value <= 0.04045 { value / 12.92 } else { ((value + 0.055) / 1.055).powf(2.4) }
        };

        0.2126 * channel(colour.r()) + 0.7152 * channel(colour.g()) + 0.0722 * channel(colour.b())
    };

    let (first, second) = (luminance(first), luminance(second));
    (first.max(second) + 0.05) / (first.min(second) + 0.05)
}

// ================================================================================
// Handing the palette to egui
// ================================================================================

/// The rounding of buttons and input fields.
const ROUNDING: CornerRadius = CornerRadius::same(3);

const BOLD: &str = "bold";
const FILLED_ICONS: &str = "phosphor-fill";

/// `text` in the heavier weight, for headings and names of fields.
pub fn strong(text: impl Into<String>) -> RichText {
    RichText::new(text).family(bold_family())
}

pub fn bold_family() -> FontFamily {
    FontFamily::Name(BOLD.into())
}

/// The font family with the icons that are areas and not outlines.
pub fn filled_icon_family() -> FontFamily {
    FontFamily::Name(FILLED_ICONS.into())
}

/// Give `context` the fonts, and both themes in `colour`. Which of the two
/// is shown is egui's own setting: it follows the system unless one was
/// chosen, and is stored with the window state. This has to run after that
/// state is loaded, or the stored styles would win over these.
pub fn install(context: &Context, colour: Color32) {
    context.set_fonts(fonts());
    set_colour(context, colour);
}

/// Derive both themes anew from `colour`.
pub fn set_colour(context: &Context, colour: Color32) {
    let palettes = Palettes::new(colour);
    context.data_mut(|data| data.insert_temp(palettes_id(), palettes));

    context.set_style_of(Theme::Light, style(Theme::Light, &palettes.light));
    context.set_style_of(Theme::Dark, style(Theme::Dark, &palettes.dark));
}

/// The text fonts are subsets of Noto Sans: Latin, Greek and Cyrillic.
fn fonts() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();
    let regular = FontData::from_static(include_bytes!("../assets/fonts/NotoSans-Regular.ttf"));
    let bold = FontData::from_static(include_bytes!("../assets/fonts/NotoSans-SemiBold.ttf"));
    fonts.font_data.insert("noto".into(), Arc::new(regular));
    fonts.font_data.insert("noto-bold".into(), Arc::new(bold));

    let text = fonts.families.entry(FontFamily::Proportional).or_default();
    text.insert(0, "noto".into());

    egui_phosphor::add_to_fonts(&mut fonts, Variant::Regular);
    egui_phosphor::add_font_bytes_as_family(&mut fonts, FILLED_ICONS, Variant::Fill.font_bytes());

    // The same fonts, with the heavy one in place of the light one.
    let mut bold = fonts.families[&FontFamily::Proportional].clone();
    bold[0] = "noto-bold".into();
    fonts.families.insert(bold_family(), bold);

    fonts
}

fn style(theme: Theme, palette: &Palette) -> Style {
    let mut style = theme.default_style();

    style.text_styles = [
        (TextStyle::Small, 11.5, FontFamily::Proportional),
        (TextStyle::Body, 13.0, FontFamily::Proportional),
        (TextStyle::Button, 13.0, FontFamily::Proportional),
        (TextStyle::Heading, 16.0, FontFamily::Proportional),
        (TextStyle::Monospace, 12.5, FontFamily::Monospace),
    ]
    .map(|(text_style, size, family)| (text_style, FontId::new(size, family)))
    .into();

    style.spacing.item_spacing = vec2(8.0, 4.0);
    style.spacing.button_padding = vec2(8.0, 4.0);
    style.spacing.interact_size.y = 26.0;

    // Text in trees, tables and bars is there to be clicked; selecting it
    // with the pointer would swallow those clicks.
    style.interaction.selectable_labels = false;

    style.visuals = visuals(theme, palette);
    style
}

fn visuals(theme: Theme, palette: &Palette) -> Visuals {
    let mut visuals = theme.default_visuals();

    visuals.panel_fill = palette.panel;
    visuals.window_fill = palette.surface;
    visuals.window_stroke = palette.border_stroke();
    visuals.extreme_bg_color = palette.surface;
    visuals.faint_bg_color = palette.stripe;
    visuals.weak_text_color = Some(palette.text_weak);
    visuals.hyperlink_color = palette.accent;
    visuals.warn_fg_color = palette.warning;
    visuals.error_fg_color = palette.error;
    visuals.selection.bg_fill = palette.selected;
    visuals.selection.stroke = Stroke::new(1.0, palette.text);

    visuals.table.header_fill = palette.panel;
    visuals.table.stripe_fill = Some(palette.stripe);
    visuals.table.hovered_row_fill = Some(palette.hovered);
    visuals.table.selected_row_fill = Some(palette.selected);
    visuals.table.outer_stroke = Stroke::NONE;
    visuals.table.corner_radius = CornerRadius::ZERO;
    visuals.table.header_stroke = palette.border_stroke();
    visuals.table.row_stroke = Stroke::NONE;
    visuals.table.column_stroke = Stroke::new(1.0, palette.hovered);
    visuals.table.cell_margin = Margin::symmetric(6, 1);

    // The states of a widget differ in fill and border only. None of them
    // grows under the pointer, which would make neighbours look uneven.
    let state = |fill: Color32, border: Color32, text: Color32| WidgetVisuals {
        bg_fill: fill,
        weak_bg_fill: fill,
        bg_stroke: Stroke::new(1.0, border),
        corner_radius: ROUNDING,
        fg_stroke: Stroke::new(1.0, text),
        expansion: 0.0,
    };

    visuals.widgets.noninteractive = state(palette.panel, palette.border, palette.text);
    visuals.widgets.inactive = state(palette.surface, palette.border, palette.text);
    visuals.widgets.hovered = state(palette.hovered, palette.text_weak, palette.text);
    visuals.widgets.active = state(palette.selected, palette.accent, palette.text);
    visuals.widgets.open = state(palette.hovered, palette.accent, palette.text);

    visuals
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever colour is chosen, every text can be read on everything it
    /// may stand on. The grid has the pure colours, black, white and grey.
    #[test]
    fn text_is_readable_for_every_choice_of_colour() {
        const LEVELS: [u8; 6] = [0, 51, 102, 153, 204, 255];

        let grid = LEVELS
            .into_iter()
            .flat_map(|r| LEVELS.into_iter().flat_map(move |g| LEVELS.map(move |b| Color32::from_rgb(r, g, b))));
        for colour in COLOURS.into_iter().chain(grid) {
            for theme in [Theme::Light, Theme::Dark] {
                let palette = Palette::new(theme, colour);

                let texts = [
                    ("text", palette.text),
                    ("text_weak", palette.text_weak),
                    ("accent", palette.accent),
                    ("warning", palette.warning),
                    ("error", palette.error),
                ];
                for (name, text) in texts {
                    for background in palette.backgrounds() {
                        let ratio = contrast(text, background);
                        assert!(ratio >= READABLE, "{theme:?} for {colour:?}: {name} on {background:?} has {ratio:.2}");
                    }
                }

                for text in [palette.text, palette.text_weak] {
                    assert!(contrast(text, palette.highlight) >= READABLE, "{theme:?}: {text:?} on the highlight");
                }

                for background in [palette.title, palette.title_tab] {
                    let ratio = contrast(palette.on_title, background);
                    assert!(ratio >= READABLE_IN_TITLE, "{theme:?} for {colour:?}: the title bar has {ratio:.2}");
                }
            }
        }
    }

    /// The colour offered first is taken as it is in the light theme, and
    /// stays recognisable in the dark one, with white text on both.
    #[test]
    fn the_default_colour_makes_a_green_title_bar_with_white_text() {
        for theme in [Theme::Light, Theme::Dark] {
            let Palette { title, on_title, .. } = Palette::new(theme, DEFAULT_COLOUR);

            if theme == Theme::Light {
                assert_eq!(title, DEFAULT_COLOUR);
            }

            assert_eq!(on_title, Color32::WHITE);
            assert!(title.g() > title.r() + 20 && title.g() > title.b() + 20, "{theme:?}: {title:?}");
        }
    }
}
