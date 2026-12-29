//! The settings of the program, as opposed to those of a project: a page of
//! cards, each about one thing.

use std::cell::Cell;
use std::path::{Path, PathBuf};

use eframe::egui::color_picker::{Alpha, color_picker_color32};
use eframe::egui::gui_zoom::{self, kb_shortcuts};
use eframe::egui::{
    CentralPanel, Color32, Frame, KeyboardShortcut, Label, RichText, ScrollArea, Sense, ThemePreference, Ui,
    WidgetInfo, accesskit, vec2,
};
use serde::{Deserialize, Serialize};

use crate::icons;
use crate::language::{Language, set_language, texts};
use crate::theme::{self, COLOURS, DEFAULT_COLOUR, Palette, strong};
use crate::widgets::icon_button;

/// What the user chose, kept between runs. The theme is not among it, since
/// egui keeps that itself.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Chosen {
    /// `None` for the language of the system.
    language: Option<Language>,
    /// Whether devices have the tabs for looking into a download.
    is_expert: bool,
    /// The colour both themes are derived from.
    colour: Option<[u8; 3]>,
    /// The file with the key that signs what is exported to ETS.
    converter_key: Option<PathBuf>,
}

pub struct Settings {
    chosen: Chosen,
    system_language: Language,
}

thread_local! {
    static EXPERT_MODE: Cell<bool> = const { Cell::new(false) };
}

/// Whether the expert mode is on. It is asked for wherever tabs are made, so
/// it is kept like the language and not handed through.
pub fn expert_mode() -> bool {
    EXPERT_MODE.get()
}

pub fn set_expert_mode(is_on: bool) {
    EXPERT_MODE.set(is_on);
}

/// The least room a card takes where there is room for more than one.
const CARD_WIDTH: f32 = 400.0;

impl Settings {
    pub fn from_storage(stored: Option<Chosen>, system_language: Language) -> Self {
        Self { chosen: stored.unwrap_or_default(), system_language }
    }

    pub fn chosen(&self) -> &Chosen {
        &self.chosen
    }

    pub fn language(&self) -> Language {
        self.chosen.language.unwrap_or(self.system_language)
    }

    pub fn is_expert(&self) -> bool {
        self.chosen.is_expert
    }

    pub fn colour(&self) -> Color32 {
        self.chosen.colour.map_or(DEFAULT_COLOUR, |[r, g, b]| Color32::from_rgb(r, g, b))
    }

    pub fn converter_key(&self) -> Option<&Path> {
        self.chosen.converter_key.as_deref()
    }

    pub fn set_converter_key(&mut self, file: PathBuf) {
        self.chosen.converter_key = Some(file);
    }

    pub fn show(&mut self, ui: &mut Ui) {
        let palette = Palette::from_ui(ui);

        CentralPanel::default().frame(Frame::new().fill(palette.panel).inner_margin(24)).show(ui, |ui| {
            ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                ui.spacing_mut().item_spacing = vec2(16.0, 16.0);

                let in_a_row = (ui.available_width() / CARD_WIDTH).floor().clamp(1.0, 3.0) as usize;
                ui.columns(in_a_row, |columns| {
                    card(&mut columns[0], icons::LANGUAGE, texts().language, texts().language_help, |ui| {
                        self.show_languages(ui)
                    });
                    card(
                        &mut columns[1 % in_a_row],
                        icons::APPEARANCE,
                        texts().appearance,
                        texts().appearance_help,
                        |ui| {
                            show_themes(ui);
                            ui.add_space(8.0);
                            self.show_colours(ui);
                            ui.add_space(8.0);
                            show_zoom(ui);
                        },
                    );
                    let expert = &mut columns[2 % in_a_row];
                    card(expert, icons::EXPERT, texts().expert_mode, texts().expert_help, |ui| {
                        if ui.checkbox(&mut self.chosen.is_expert, texts().show_plans).changed() {
                            set_expert_mode(self.chosen.is_expert);
                        }
                    });
                    card(&mut columns[3 % in_a_row], icons::INFORMATION, texts().about, texts().about_help, show_about);
                });
            });
        });
    }

    fn show_languages(&mut self, ui: &mut Ui) {
        let before = self.chosen.language;

        let system = format!("{} ({})", texts().like_the_system, self.system_language.name());
        ui.radio_value(&mut self.chosen.language, None, system);
        for language in Language::ALL {
            ui.radio_value(&mut self.chosen.language, Some(language), language.name());
        }

        if self.chosen.language != before {
            set_language(self.language());
            ui.ctx().request_repaint();
        }
    }

    fn show_colours(&mut self, ui: &mut Ui) {
        let before = self.colour();
        let mut colour = before;
        ui.label(strong(texts().colour));

        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;

            for (name, offered) in texts().colours.into_iter().zip(COLOURS) {
                let (area, response) = ui.allocate_exact_size(vec2(22.0, 22.0), Sense::click());
                let is_chosen = before == offered;
                response.widget_info(|| WidgetInfo::selected(accesskit::Role::RadioButton, true, is_chosen, name));

                ui.painter().circle_filled(area.center(), 9.0, offered);
                if is_chosen || response.hovered() {
                    ui.painter().circle_stroke(area.center(), 10.5, (1.5, ui.visuals().text_color()));
                }

                if response.on_hover_text(name).clicked() {
                    colour = offered;
                }
            }
        });

        ui.collapsing(texts().another_colour, |ui| color_picker_color32(ui, &mut colour, Alpha::Opaque));

        if colour != before {
            self.chosen.colour = Some([colour.r(), colour.g(), colour.b()]);
            theme::set_colour(ui.ctx(), colour);
        }
    }
}

fn show_themes(ui: &mut Ui) {
    let choices = [
        (ThemePreference::System, icons::FOLLOW_SYSTEM, texts().like_the_system),
        (ThemePreference::Light, icons::LIGHT, texts().light),
        (ThemePreference::Dark, icons::DARK, texts().dark),
    ];
    let chosen = ui.options(|options| options.theme_preference);

    ui.label(strong(texts().theme));
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;

        for (choice, icon, label) in choices {
            if ui.selectable_label(choice == chosen, format!("{icon}  {label}")).clicked() {
                ui.ctx().set_theme(choice);
            }
        }
    });
}

/// egui itself zooms by these keys and keeps the zoom between two runs. This
/// shows that it is there, and does the same with the mouse.
fn show_zoom(ui: &mut Ui) {
    let factor = ui.ctx().zoom_factor();

    ui.label(strong(texts().zoom));
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;

        let button = |ui: &mut Ui, icon: &str, name: &str, shortcut: &KeyboardShortcut| {
            let name = format!("{name} ({})", ui.ctx().format_shortcut(shortcut));
            icon_button(ui, true, icon, &name).clicked()
        };

        if button(ui, icons::REMOVE, texts().zoom_out, &kb_shortcuts::ZOOM_OUT) {
            gui_zoom::zoom_out(ui.ctx());
        }
        ui.label(format!("{:.0} %", factor * 100.0));
        if button(ui, icons::ADD, texts().zoom_in, &kb_shortcuts::ZOOM_IN) {
            gui_zoom::zoom_in(ui.ctx());
        }
        if factor != 1.0 && button(ui, icons::RESET, texts().zoom_reset, &kb_shortcuts::ZOOM_RESET) {
            ui.ctx().set_zoom_factor(1.0);
        }
    });
}

/// TODO: The notices of all the crates in the program belong here as well.
/// Only those of the fonts are here.
fn show_about(ui: &mut Ui) {
    ui.label((texts().version)(env!("CARGO_PKG_VERSION")));

    ui.collapsing(texts().font_licenses, |ui| {
        let notices = [
            ("Noto Sans", include_str!("../assets/fonts/OFL.txt")),
            ("Phosphor Icons", "Copyright 2023 Phosphor Icons. MIT License."),
        ];

        for (font, notice) in notices {
            ui.label(strong(font));
            ui.add(Label::new(RichText::new(notice).small()).wrap());
        }
    });
}

fn card(ui: &mut Ui, icon: &str, title: &str, help: &str, contents: impl FnOnce(&mut Ui)) {
    let palette = Palette::from_ui(ui);

    let frame = Frame::new().fill(palette.surface).stroke(palette.border_stroke()).inner_margin(20);
    frame.show(ui, |ui| {
        ui.set_width(ui.available_width());

        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing = vec2(8.0, 6.0);

            ui.horizontal(|ui| {
                ui.label(RichText::new(icon).size(22.0).color(palette.accent));
                ui.label(strong(title).size(17.0).color(palette.accent));
            });
            ui.add(Label::new(RichText::new(help).color(palette.text_weak)).wrap());
            ui.add_space(4.0);

            contents(ui);
        });
    });
}
