//! The parameters of a device: the pages of its product as a tree, and the
//! controls of one page beside it.
//!
//! What there is to set comes from the product, and depends on what is set
//! already. A control therefore only says what the user wants, and the page
//! is made anew once the project has taken it.

use std::collections::HashMap;
use std::io::Cursor;

use eframe::egui::{
    Align, CentralPanel, ColorImage, ComboBox, Frame, Grid, Key, Label, Layout, Margin, Panel, RichText, ScrollArea,
    TextEdit, TextureHandle, TextureOptions, Ui, Widget, WidgetInfo, accesskit, vec2,
};
use image::ImageReader;
use zweidraehte_editor::{DeviceLoad, ProductEditor, Session};
use zweidraehte_ets_files::runtime::model::ParameterValue;
use zweidraehte_ets_files::runtime::presentation::{
    ContentItem, FormNode, FormPresentation, NodeType, ParameterTable, ParameterTableCell, WidgetType,
};
use zweidraehte_project::ProjectDeviceId;

use crate::icons;
use crate::language::texts;
use crate::properties::Change;
use crate::theme::{Palette, strong};
use crate::tree::{Node, TreeState};
use crate::widgets::icon_button;

/// What the user did in the parameters.
#[derive(Debug)]
pub enum ParameterAction {
    /// Set a parameter, or a line that says why the text typed is no value.
    Edit(Result<Change, String>),
    /// Load the product once more.
    TryAgain,
}

enum State {
    Loading,
    Failed(String),
    Ready,
}

/// A value being typed. It becomes an edit when its field loses the focus,
/// since every edit goes through the whole project and is a step to undo.
struct Typed {
    id: String,
    name: String,
    text: String,
    widget: WidgetType,
}

pub struct ParameterView {
    device: ProjectDeviceId,
    state: State,

    nodes: Vec<Node<String>>,
    /// What the product knows the nodes as.
    kinds: HashMap<String, NodeType>,
    tree: TreeState<String>,
    page: Option<String>,
    content: Vec<ContentItem>,

    typed: Option<Typed>,
    /// The pictures of the product seen so far; `None` for one that cannot
    /// be drawn.
    pictures: HashMap<String, Option<TextureHandle>>,
}

const TREE_WIDTH: f32 = 230.0;
/// How much of a page the names of the parameters take.
const NAME_SHARE: f32 = 0.45;
const FIELD_WIDTH: f32 = 260.0;
const NUMBER_WIDTH: f32 = 100.0;

impl ParameterView {
    pub fn new(session: &Session, device: &ProjectDeviceId) -> Self {
        let mut view = Self {
            device: device.clone(),
            state: match session.device_load(device) {
                DeviceLoad::Open => State::Ready,
                DeviceLoad::Failed(reason) => State::Failed(reason.to_owned()),
                _ => State::Loading,
            },
            nodes: Vec::new(),
            kinds: HashMap::new(),
            tree: TreeState::default(),
            page: None,
            content: Vec::new(),
            typed: None,
            pictures: HashMap::new(),
        };

        if let Some(product) = session.editor().device(device) {
            let form = FormPresentation::new(&product.view().device);
            view.nodes = form.tree().into_iter().map(|node| take_node(node, &mut view.kinds)).collect();

            if let Some(first) = view.nodes.iter().find_map(|node| view.first_page(node)) {
                view.go_to(product, first);
            }
        }

        view
    }

    /// Show the page that `other` does, which was made before the project
    /// changed.
    pub fn look_like(&mut self, other: Self, session: &Session) {
        if self.device != other.device {
            return;
        }

        self.typed = other.typed;
        self.pictures = other.pictures;

        let Some(product) = session.editor().device(&self.device) else { return };
        if self.nodes.is_empty() || other.nodes.is_empty() {
            return;
        }

        self.tree = other.tree;
        if let Some(page) = other.page.filter(|page| self.kinds.contains_key(page)) {
            self.show_page(product, page);
        }
    }

    /// The first page in `node`, which is the node itself unless it only
    /// holds other pages.
    fn first_page(&self, node: &Node<String>) -> Option<String> {
        match self.kinds.get(&node.key)? {
            NodeType::DeviceSettings | NodeType::Channel(_) => {
                node.children.iter().find_map(|child| self.first_page(child))
            }
            NodeType::ParameterBlock { .. } | NodeType::ModuleInstance { .. } => Some(node.key.clone()),
        }
    }

    fn go_to(&mut self, product: &ProductEditor, page: String) {
        self.tree.reveal(&self.nodes, &page);
        self.show_page(product, page);
    }

    fn show_page(&mut self, product: &ProductEditor, page: String) {
        if let Some(kind) = self.kinds.get(&page) {
            self.content = FormPresentation::new(&product.view().device).page(kind);
            self.page = Some(page);
        }
    }

    pub fn is_typing(&self) -> bool {
        self.typed.is_some()
    }

    /// What is typed and not yet an edit, before anything that leaves the
    /// field or needs the whole project.
    pub fn take(&mut self) -> Option<Result<Change, String>> {
        let Typed { id, name, text, widget } = self.typed.take()?;

        let value = read(&name, &text, &widget)?;

        Some(value.map(|value| Change::Parameter { id, name, value }))
    }

    // ================================================================================
    // Drawing
    // ================================================================================

    pub fn show(&mut self, ui: &mut Ui, session: &Session) -> Vec<ParameterAction> {
        let mut actions = Vec::new();

        let product = match (&self.state, session.editor().device(&self.device)) {
            (State::Ready, Some(product)) => product,
            (State::Failed(reason), _) => {
                Frame::new().inner_margin(16).show(ui, |ui| {
                    ui.label(strong(texts().product_not_loaded));
                    ui.add(Label::new(reason).wrap());
                    ui.add_space(8.0);

                    if ui.button(format!("{}  {}", icons::RELOAD, texts().try_again)).clicked() {
                        actions.push(ParameterAction::TryAgain);
                    }
                });
                return actions;
            }
            _ => {
                ui.centered_and_justified(|ui| ui.weak(texts().loading_product));
                return actions;
            }
        };

        let Some(page) = self.page.clone() else {
            ui.centered_and_justified(|ui| ui.weak(texts().no_pages));
            return actions;
        };

        let palette = Palette::from_ui(ui);
        let widest = ui.available_width() / 2.0;
        let chosen = Panel::left(ui.scope_id().with("pages"))
            .default_size(TREE_WIDTH.min(widest))
            .size_range(100.0..=widest.max(100.0))
            .frame(Frame::new().fill(palette.panel))
            .show(ui, |ui| self.tree.show(ui, &self.nodes, &page))
            .inner;

        // A node that only holds pages opens, and shows the first of them.
        if let Some(chosen) = chosen {
            actions.extend(self.take().map(ParameterAction::Edit));
            self.tree.set_open(chosen.clone(), true);

            let node = find_node(&self.nodes, &chosen);
            if let Some(page) = node.and_then(|node| self.first_page(node)) {
                self.go_to(product, page);
            }
        }

        CentralPanel::default().frame(Frame::new().fill(palette.surface)).show(ui, |ui| {
            // Each page has a scroll position of its own.
            ScrollArea::vertical().id_salt(&self.page).auto_shrink(false).show(ui, |ui| {
                Frame::new().inner_margin(12).show(ui, |ui| {
                    ui.spacing_mut().item_spacing = vec2(8.0, 6.0);
                    ui.set_width(ui.available_width());

                    let content = std::mem::take(&mut self.content);
                    for (index, item) in content.iter().enumerate() {
                        ui.push_id(index, |ui| self.show_item(ui, product, item, &mut actions));
                    }
                    self.content = content;
                });
            });
        });

        actions
    }

    fn show_item(
        &mut self,
        ui: &mut Ui,
        product: &ProductEditor,
        item: &ContentItem,
        actions: &mut Vec<ParameterAction>,
    ) {
        let palette = Palette::from_ui(ui);

        match item {
            ContentItem::Parameter { param_id, text, suffix, widget, is_non_default } => {
                in_two_columns(
                    ui,
                    |ui| {
                        let text = RichText::new(clean(text));
                        let text = if *is_non_default { text.color(palette.accent) } else { text };
                        ui.add(Label::new(text).wrap());
                    },
                    |ui| {
                        let control = Control { id: param_id, name: text, widget, suffix: suffix.as_deref() };
                        self.show_control(ui, product, &control, *is_non_default, actions);
                    },
                );
            }

            ContentItem::Separator { text, ui_hint } => {
                let text = clean(text.as_deref().unwrap_or_default());

                match ui_hint.as_deref() {
                    Some("HorizontalRuler") => {
                        ui.separator();
                    }
                    Some("Information") => {
                        Frame::new().fill(palette.stripe).inner_margin(Margin::symmetric(8, 6)).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_top(|ui| {
                                ui.colored_label(palette.accent, icons::INFORMATION);
                                ui.add(Label::new(text.trim()).wrap());
                            });
                        });
                    }
                    _ if text.trim().is_empty() => ui.add_space(10.0),
                    // One line is a heading, more of them are an explanation.
                    // Spaces in front are how products indent.
                    _ if text.trim_end().contains('\n') => {
                        ui.add(Label::new(text.trim_end()).wrap());
                    }
                    _ => {
                        ui.add_space(4.0);
                        ui.add(Label::new(strong(text.trim_end())).wrap());
                    }
                }
            }

            ContentItem::CommObject { name, function, dpt } => {
                ui.horizontal_wrapped(|ui| {
                    ui.label(icons::LINK.text(&palette, 15.0));
                    ui.label(clean(name));
                    ui.weak(clean(function));
                    ui.weak(dpt);
                });
            }

            ContentItem::Picture { ref_id, text, .. } => {
                let picture =
                    self.pictures.entry(ref_id.clone()).or_insert_with(|| load_picture(ui, product, ref_id)).clone();
                let text = clean(text.as_deref().unwrap_or_default());

                let show_picture = |ui: &mut Ui| {
                    if let Some(picture) = picture {
                        ui.add(eframe::egui::Image::new(&picture).max_width(ui.available_width()));
                    }
                };
                if text.trim().is_empty() {
                    show_picture(ui);
                } else {
                    in_two_columns(ui, |ui| _ = ui.add(Label::new(text).wrap()), show_picture);
                }
            }

            ContentItem::Table(table) => self.show_table(ui, product, table, actions),
        }
    }

    fn show_table(
        &mut self,
        ui: &mut Ui,
        product: &ProductEditor,
        table: &ParameterTable,
        actions: &mut Vec<ParameterAction>,
    ) {
        ScrollArea::horizontal().show(ui, |ui| {
            Grid::new("table").striped(true).spacing([16.0, 6.0]).show(ui, |ui| {
                ui.label(strong(clean(&table.corner_label)));
                for column in &table.columns {
                    ui.label(strong(clean(&column.text)));
                }
                ui.end_row();

                for row in &table.rows {
                    ui.label(clean(&row.text));

                    for (cell, column) in row.cells.iter().zip(&table.columns) {
                        match cell {
                            Some(ParameterTableCell::Parameter { param_id, suffix, widget, is_non_default }) => {
                                // A cell has no name but where it is.
                                let name = format!("{} {}", clean(&row.text), clean(&column.text));
                                let control =
                                    Control { id: param_id, name: name.trim(), widget, suffix: suffix.as_deref() };

                                ui.horizontal(|ui| self.show_control(ui, product, &control, *is_non_default, actions));
                            }
                            Some(ParameterTableCell::Text(text)) => _ = ui.label(clean(text)),
                            None => _ = ui.label(""),
                        }
                    }
                    ui.end_row();
                }
            });
        });
    }

    /// The control of one parameter with its unit, and a button that gives
    /// it its default back.
    fn show_control(
        &mut self,
        ui: &mut Ui,
        product: &ProductEditor,
        control: &Control<'_>,
        is_non_default: bool,
        actions: &mut Vec<ParameterAction>,
    ) {
        let Control { id, name, widget, suffix } = control;
        let change = |value| Change::Parameter { id: (*id).to_owned(), name: clean(name), value };

        ui.push_id(id, |ui| {
            ui.horizontal(|ui| {
                match widget {
                    WidgetType::Dropdown { options, current_idx } => {
                        if let Some(value) = show_options(ui, name, options, *current_idx) {
                            actions.push(ParameterAction::Edit(Ok(change(ParameterValue::Integer(value)))));
                        }
                    }
                    WidgetType::ReadOnly { value } => _ = ui.weak(value),
                    WidgetType::Number { .. } | WidgetType::Float { .. } | WidgetType::Text { .. } => {
                        actions.extend(self.show_field(ui, control).map(ParameterAction::Edit));
                    }
                }

                if let Some(suffix) = suffix {
                    ui.weak(clean(suffix));
                }

                if is_non_default
                    && !matches!(widget, WidgetType::ReadOnly { .. })
                    && let Some(default) = product.view().device.parameter_description(id).and_then(|it| it.default)
                    && icon_button(ui, true, icons::RESET, texts().reset_parameter).clicked()
                {
                    self.typed = None;
                    actions.push(ParameterAction::Edit(Ok(change(default))));
                }
            });
        });
    }

    fn show_field(&mut self, ui: &mut Ui, control: &Control<'_>) -> Option<Result<Change, String>> {
        let is_typed = self.typed.as_ref().is_some_and(|typed| typed.id == control.id);
        let mut text = match &self.typed {
            Some(typed) if is_typed => typed.text.clone(),
            _ => shown_value(control.widget),
        };

        let is_text = matches!(control.widget, WidgetType::Text { .. });
        let width = if is_text { FIELD_WIDTH } else { NUMBER_WIDTH };
        let field = TextEdit::singleline(&mut text).desired_width(width).margin(Margin::symmetric(8, 4)).ui(ui);
        let name = clean(control.name);
        ui.ctx().accesskit_node_builder(field.id, |node| node.set_label(name.as_str()));

        let field = match control.widget {
            WidgetType::Number { min: Some(min), max: Some(max), .. } => {
                field.on_hover_text((texts().between)(&min.to_string(), &max.to_string()))
            }
            WidgetType::Float { min, max, .. } => {
                field.on_hover_text((texts().between)(&min.to_string(), &max.to_string()))
            }
            _ => field,
        };

        if field.changed() {
            self.typed = Some(Typed { id: control.id.to_owned(), name, text, widget: control.widget.clone() });
            return None;
        }

        if field.lost_focus() && ui.input(|input| input.key_pressed(Key::Escape)) {
            self.typed = None;
        }

        // Not `lost_focus`: a page can go while its field has the focus, and
        // come back without it.
        let is_done = self.typed.as_ref().is_some_and(|typed| typed.id == control.id) && !field.has_focus();
        if is_done { self.take() } else { None }
    }
}

struct Control<'a> {
    id: &'a str,
    name: &'a str,
    widget: &'a WidgetType,
    suffix: Option<&'a str>,
}

/// Products break their lines as Windows does.
fn clean(text: &str) -> String {
    text.replace("\r\n", "\n")
}

fn take_node(node: FormNode, kinds: &mut HashMap<String, NodeType>) -> Node<String> {
    let icon = if node.is_group() { icons::PARAMETER_GROUP } else { icons::PARAMETER_PAGE };
    let name = match node.node_type {
        // The pages that are in no channel, for which products have no name.
        NodeType::DeviceSettings => texts().device_settings.to_owned(),
        _ => clean(&node.name).replace('\n', " "),
    };
    let name = if name.trim().is_empty() { "–" } else { name.trim() };
    kinds.insert(node.id.clone(), node.node_type);

    let children = node.children.into_iter().map(|child| take_node(child, kinds)).collect();
    Node::new(node.id, icon, name).with_children(children)
}

fn find_node<'a>(nodes: &'a [Node<String>], key: &str) -> Option<&'a Node<String>> {
    nodes.iter().find_map(|node| if node.key == key { Some(node) } else { find_node(&node.children, key) })
}

/// The name of a parameter at the left, and its control beside it.
fn in_two_columns(ui: &mut Ui, name: impl FnOnce(&mut Ui), control: impl FnOnce(&mut Ui)) {
    let width = (ui.available_width() * NAME_SHARE).clamp(80.0, 420.0);

    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(width);
            // On the line of the text in a control.
            ui.add_space(5.0);
            name(ui);
        });
        ui.vertical(control);
    });
}

/// Two options are in sight at once, more of them in a list. Returns the
/// value of one just chosen.
fn show_options(ui: &mut Ui, name: &str, options: &[(i64, String)], current: usize) -> Option<i64> {
    let mut chosen = current;

    if options.len() <= 2 {
        ui.horizontal_wrapped(|ui| {
            for (index, (_, text)) in options.iter().enumerate() {
                ui.radio_value(&mut chosen, index, clean(text));
            }
        });
    } else {
        let text = options.get(current).map(|(_, text)| clean(text)).unwrap_or_default();
        let list = ComboBox::from_id_salt("options").selected_text(&text).width(FIELD_WIDTH).truncate();

        let shown = list.show_ui(ui, |ui| {
            for (index, (_, text)) in options.iter().enumerate() {
                ui.selectable_value(&mut chosen, index, clean(text));
            }
        });
        shown.response.widget_info(|| {
            let mut info = WidgetInfo::labeled(accesskit::Role::ComboBox, true, clean(name));
            info.current_text_value = Some(text.clone());
            info
        });
    }

    if chosen == current { None } else { options.get(chosen).map(|(value, _)| *value) }
}

fn shown_value(widget: &WidgetType) -> String {
    match widget {
        WidgetType::Number { value, .. } => value.to_string(),
        WidgetType::Float { value, .. } => value.to_string(),
        WidgetType::Text { value } | WidgetType::ReadOnly { value } => value.clone(),
        WidgetType::Dropdown { .. } => String::new(),
    }
}

/// The value that `text` stands for, or why there is none. `None` where it
/// is the value the parameter has.
fn read(name: &str, text: &str, widget: &WidgetType) -> Option<Result<ParameterValue, String>> {
    if text == shown_value(widget) {
        return None;
    }

    let number = text.trim();
    let no_number = || (texts().no_number)(number);
    let outside = |min: String, max: String| format!("{}: {}", clean(name), (texts().between)(&min, &max));

    match widget {
        WidgetType::Number { value, min, max } => Some(match number.parse::<i64>() {
            Ok(typed) if typed == *value => return None,
            Ok(typed) if min.is_some_and(|min| typed < min) || max.is_some_and(|max| typed > max) => {
                let bound = |bound: &Option<i64>| bound.map_or_else(|| "…".to_owned(), |bound| bound.to_string());
                Err(outside(bound(min), bound(max)))
            }
            Ok(typed) => Ok(ParameterValue::Integer(typed)),
            Err(_) => Err(no_number()),
        }),
        // Both ways to write the point are taken, whatever the language.
        WidgetType::Float { value, min, max } => Some(match number.replace(',', ".").parse::<f64>() {
            Ok(typed) if typed == *value => return None,
            Ok(typed) if (*min..=*max).contains(&typed) => Ok(ParameterValue::Float(typed)),
            Ok(_) => Err(outside(min.to_string(), max.to_string())),
            Err(_) => Err(no_number()),
        }),
        WidgetType::Text { .. } => Some(Ok(ParameterValue::Text(text.to_owned()))),
        WidgetType::Dropdown { .. } | WidgetType::ReadOnly { .. } => None,
    }
}

/// `None` for a picture that is not there, or of a kind or a size that
/// cannot be drawn. The page is of use without it.
fn load_picture(ui: &Ui, product: &ProductEditor, ref_id: &str) -> Option<TextureHandle> {
    let picture = product.picture(ref_id)?;

    // Some products name a picture against its content.
    let decoded = ImageReader::new(Cursor::new(&picture.bytes)).with_guessed_format().ok()?.decode().ok()?;
    let largest = ui.input(|input| input.max_texture_side) as u32;
    if decoded.width() > largest || decoded.height() > largest {
        return None;
    }

    let size = [decoded.width() as usize, decoded.height() as usize];
    let image = ColorImage::from_rgba_unmultiplied(size, &decoded.to_rgba8());

    Some(ui.ctx().load_texture(ref_id, image, TextureOptions::LINEAR))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_read_within_its_bounds() {
        let level = WidgetType::Number { value: 60, min: Some(0), max: Some(100) };

        assert_eq!(read("Level", " 70 ", &level), Some(Ok(ParameterValue::Integer(70))));
        assert_eq!(read("Level", "060", &level), None, "it has that value");
        assert_eq!(read("Level", "101", &level), Some(Err("Level: From 0 to 100".into())));
        assert_eq!(read("Level", "bright", &level), Some(Err("“bright” is no number".into())));
    }

    #[test]
    fn a_comma_and_a_point_are_the_same_in_a_fraction() {
        let offset = WidgetType::Float { value: 0.5, min: -5.0, max: 5.0 };

        assert_eq!(read("Offset", "1,5", &offset), Some(Ok(ParameterValue::Float(1.5))));
        assert_eq!(read("Offset", "0.50", &offset), None);
        assert!(matches!(read("Offset", "NaN", &offset), Some(Err(_))));
    }
}
