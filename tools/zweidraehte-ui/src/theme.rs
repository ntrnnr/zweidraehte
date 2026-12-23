//! The colours of the light and the dark theme, and how egui takes them on.
//!
//! Widgets never name a colour of their own. They ask for the [`Palette`] of
//! the theme that is shown and use the token that says what the colour is
//! for. Chrome is a neutral grey, blue marks what is selected or can be acted
//! on, and green is kept for one thing: a device that is programmed.

use eframe::egui::style::WidgetVisuals;
use eframe::egui::{
    Color32, Context, CornerRadius, FontDefinitions, FontFamily, FontId, Margin, Stroke, Style, TextStyle, Theme, Ui,
    Visuals, vec2,
};
use egui_phosphor::Variant;

/// What the colours of one theme are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    /// The bar with the project tabs.
    pub chrome: Color32,
    /// Bars and panes around the content: toolbar, tab strips, properties.
    pub panel: Color32,
    /// Behind trees, tables and input fields.
    pub surface: Color32,
    /// Every other row of a table.
    pub stripe: Color32,
    /// Under the pointer.
    pub hovered: Color32,
    /// The selected row of a tree or a table.
    pub selected: Color32,
    /// Between panes, and around input fields.
    pub border: Color32,

    pub text: Color32,
    /// Text that explains other text, and icons.
    pub text_weak: Color32,

    /// Links, the focused pane, and the button that carries on.
    pub accent: Color32,

    // TODO: Nothing shows a programming status yet; the status columns come
    // with the operations on the bus.
    #[allow(dead_code)]
    pub programmed: Color32,
    pub warning: Color32,
    pub error: Color32,
}

const LIGHT: Palette = Palette {
    chrome: Color32::from_rgb(0xDA, 0xDD, 0xE2),
    panel: Color32::from_rgb(0xF3, 0xF4, 0xF6),
    surface: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    stripe: Color32::from_rgb(0xF8, 0xF9, 0xFA),
    hovered: Color32::from_rgb(0xEA, 0xEE, 0xF4),
    selected: Color32::from_rgb(0xD5, 0xE5, 0xFB),
    border: Color32::from_rgb(0xCB, 0xCF, 0xD6),
    text: Color32::from_rgb(0x1B, 0x1E, 0x24),
    text_weak: Color32::from_rgb(0x55, 0x5C, 0x68),
    accent: Color32::from_rgb(0x12, 0x5A, 0xBC),
    programmed: Color32::from_rgb(0x1E, 0x7B, 0x34),
    warning: Color32::from_rgb(0x85, 0x4E, 0x00),
    error: Color32::from_rgb(0xB9, 0x1C, 0x1C),
};

const DARK: Palette = Palette {
    chrome: Color32::from_rgb(0x14, 0x16, 0x1A),
    panel: Color32::from_rgb(0x23, 0x26, 0x2C),
    surface: Color32::from_rgb(0x1B, 0x1D, 0x22),
    stripe: Color32::from_rgb(0x20, 0x23, 0x28),
    hovered: Color32::from_rgb(0x2E, 0x33, 0x3B),
    selected: Color32::from_rgb(0x24, 0x40, 0x66),
    border: Color32::from_rgb(0x3B, 0x40, 0x49),
    text: Color32::from_rgb(0xE4, 0xE7, 0xEC),
    text_weak: Color32::from_rgb(0xA5, 0xAC, 0xB8),
    accent: Color32::from_rgb(0x7F, 0xB4, 0xFF),
    programmed: Color32::from_rgb(0x5C, 0xC8, 0x77),
    warning: Color32::from_rgb(0xF0, 0xB1, 0x4A),
    error: Color32::from_rgb(0xFF, 0x8A, 0x80),
};

impl Palette {
    pub const fn of(theme: Theme) -> Self {
        match theme {
            Theme::Light => LIGHT,
            Theme::Dark => DARK,
        }
    }

    /// The palette of the theme `ui` is drawn in.
    pub fn from_ui(ui: &Ui) -> Self {
        Self::of(if ui.visuals().dark_mode { Theme::Dark } else { Theme::Light })
    }

    pub fn border_stroke(&self) -> Stroke {
        Stroke::new(1.0, self.border)
    }
}

// ================================================================================
// Handing the palette to egui
// ================================================================================

/// The rounding of buttons and input fields.
const ROUNDING: CornerRadius = CornerRadius::same(4);

/// Give `context` the fonts and both themes. Which of the two is shown is
/// egui's own setting: it follows the system unless one was chosen, and is
/// stored with the window state. This has to run after that state is loaded,
/// or the stored styles would win over these.
pub fn install(context: &Context) {
    let mut fonts = FontDefinitions::default();
    egui_phosphor::add_to_fonts(&mut fonts, Variant::Regular);
    context.set_fonts(fonts);

    for theme in [Theme::Light, Theme::Dark] {
        context.set_style_of(theme, style(theme));
    }
}

fn style(theme: Theme) -> Style {
    let mut style = theme.default_style();

    style.text_styles = [
        (TextStyle::Small, 12.0, FontFamily::Proportional),
        (TextStyle::Body, 14.0, FontFamily::Proportional),
        (TextStyle::Button, 14.0, FontFamily::Proportional),
        (TextStyle::Heading, 18.0, FontFamily::Proportional),
        (TextStyle::Monospace, 13.0, FontFamily::Monospace),
    ]
    .map(|(text_style, size, family)| (text_style, FontId::new(size, family)))
    .into();

    style.spacing.item_spacing = vec2(8.0, 4.0);
    style.spacing.button_padding = vec2(8.0, 4.0);
    style.spacing.interact_size.y = 26.0;

    // Text in trees, tables and bars is there to be clicked; selecting it
    // with the pointer would swallow those clicks.
    style.interaction.selectable_labels = false;

    style.visuals = visuals(theme);
    style
}

fn visuals(theme: Theme) -> Visuals {
    let palette = Palette::of(theme);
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
    visuals.table.column_stroke = palette.border_stroke();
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

    /// Every colour used for text can be read on every background it may
    /// stand on, by the 4.5 the WCAG 2 asks of text of normal size.
    #[test]
    fn text_is_readable_on_every_background_of_both_themes() {
        for theme in [Theme::Light, Theme::Dark] {
            let palette = Palette::of(theme);

            let backgrounds = [
                ("chrome", palette.chrome),
                ("panel", palette.panel),
                ("surface", palette.surface),
                ("stripe", palette.stripe),
                ("hovered", palette.hovered),
                ("selected", palette.selected),
            ];

            let texts = [
                ("text", palette.text),
                ("text_weak", palette.text_weak),
                ("accent", palette.accent),
                ("warning", palette.warning),
                ("error", palette.error),
            ];

            for (background_name, background) in backgrounds {
                for (text_name, text) in texts {
                    let ratio = contrast(text, background);

                    assert!(ratio >= 4.5, "{theme:?}: {text_name} on {background_name} has a contrast of {ratio:.2}");
                }
            }

            // The status is an icon in a table row, where 3 is enough.
            for background in [palette.surface, palette.stripe, palette.hovered, palette.selected] {
                assert!(contrast(palette.programmed, background) >= 3.0, "{theme:?}: programmed");
            }
        }
    }
}
