//! What datapoint types are called, and the list to choose one from.
//!
//! The names come from the Master Data at hand. There may be none, and a
//! project may use a type that it does not have: one of a manufacturer, or a
//! newer one. So a type can also be typed as its number.

use eframe::egui::{
    Align2, ComboBox, Id, Key, Modifiers, PopupCloseBehavior, ScrollArea, Sense, TextEdit, TextStyle, TextWrapMode, Ui,
    Widget, WidgetInfo, WidgetText, accesskit, pos2, vec2,
};
use zweidraehte_ets_files::datapoint_types::{DatapointTypes, Subtype};
use zweidraehte_ets_files::runtime::{ProductDptReference, ProductDptReferences};

use crate::language::{language, texts};
use crate::table::Cell;
use crate::theme::{Palette, bold_family};
use crate::widgets::scroll_to_row;

// ================================================================================
// Names
// ================================================================================

fn text_of(subtype: &Subtype) -> &str {
    subtype.text.in_language(language().product_tag())
}

/// `id`, which is spelled as in a project, with what it is: `1.001 switch`.
pub fn label(types: Option<&DatapointTypes>, id: &str) -> String {
    match types.and_then(|types| types.find(id)) {
        Some(subtype) => format!("{id} {}", text_of(subtype)),
        None => id.to_owned(),
    }
}

/// The two numbers of a type. A product may name the main type alone.
fn numbers(id: &str) -> Option<ProductDptReference> {
    ProductDptReferences::parse(id).map(|references| references.preferred())
}

/// How a project spells the data type that a product gives an object:
/// `1.001` for `DPST-1-1`.
pub fn id_of_product(product: &str) -> String {
    match numbers(product) {
        Some(ProductDptReference { main, subtype: Some(subtype) }) => format!("{main}.{subtype:03}"),
        Some(ProductDptReference { main, subtype: None }) => format!("{main}.*"),
        None => product.to_owned(),
    }
}

/// The label in a table, where types sort by their numbers.
pub fn cell(types: Option<&DatapointTypes>, id: &str) -> Cell {
    let main = id.split_once('.').and_then(|(main, _)| main.parse::<u32>().ok());
    let subtype = numbers(id).and_then(|numbers| numbers.subtype).unwrap_or_default();

    match main {
        Some(main) => Cell::numbered(main << 16 | u32::from(subtype), label(types, id)),
        None => Cell::text(id),
    }
}

/// The type whose number was typed, spelled as in a project. The zeros in
/// front of the subtype can be left out.
fn typed_id(text: &str) -> Option<String> {
    let number = |digits: &str| {
        let is_number = !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());

        digits.parse::<u16>().ok().filter(|_| is_number)
    };
    let (main, subtype) = text.trim().split_once('.')?;

    Some(format!("{}.{:03}", number(main)?, number(subtype)?))
}

// ================================================================================
// The list
// ================================================================================

/// One line of the open list.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Line {
    Heading(String),
    Choice {
        /// `None` for no type at all.
        id: Option<String>,
        text: String,
        /// What the standard calls the type.
        name: String,
    },
}

/// The lines for what is typed into the search field. `suggested` are the
/// types that the objects linked with the group address have.
fn lines(types: Option<&DatapointTypes>, search: &str, suggested: &[String]) -> Vec<Line> {
    let choice = |id: &str| {
        let subtype = types.and_then(|types| types.find(id));
        let name = subtype.map(|subtype| subtype.name.clone()).unwrap_or_default();

        Line::Choice { id: Some(id.to_owned()), text: label(types, id), name }
    };
    let mut lines = Vec::new();

    if search.trim().is_empty() {
        lines.push(Line::Choice { id: None, text: texts().not_chosen.to_owned(), name: String::new() });

        if !suggested.is_empty() {
            lines.push(Line::Heading(texts().of_linked_objects.to_owned()));
            lines.extend(suggested.iter().map(|id| choice(id)));
        }
    }

    // A number that was typed in full goes first, or last where nobody knows
    // it: it may be the beginning of a longer one that is in the list.
    let typed = typed_id(search);
    let is_known = |id: &String| types.is_some_and(|types| types.find(id).is_some());
    lines.extend(typed.as_ref().filter(|id| is_known(id)).map(|id| choice(id)));

    let search_words = search.to_lowercase();
    let words: Vec<&str> = search_words.split_whitespace().collect();

    for main in types.into_iter().flat_map(DatapointTypes::main_types) {
        let heading = format!("{}.*  {}", main.number, main.text.in_language(language().product_tag()));

        let matches = main.subtypes.iter().filter(|subtype| {
            let all = format!("{} {} {} {heading}", subtype.id(), text_of(subtype), subtype.name).to_lowercase();

            words.iter().all(|word| all.contains(word)) && typed.as_deref() != Some(&subtype.id())
        });
        let mut choices = matches.map(|subtype| choice(&subtype.id())).peekable();

        if choices.peek().is_some() {
            lines.push(Line::Heading(heading.clone()));
            lines.extend(choices);
        }
    }

    if let Some(id) = typed.filter(|id| !is_known(id)) {
        lines.push(Line::Choice { text: (texts().unknown_data_type)(&id), id: Some(id), name: String::new() });
    }

    lines
}

/// A field that opens a list of all data types, with a search in it.
#[derive(Debug, Default)]
pub struct DataTypePicker {
    is_open: bool,
    search: String,
    /// The choice that the arrow keys are at, by its line.
    current: usize,
}

const ROW_HEIGHT: f32 = 24.0;
const LIST_HEIGHT: f32 = 320.0;
const LIST_WIDTH: f32 = 460.0;

impl DataTypePicker {
    /// Draw the field with the type that is `chosen`, named by `field`, and
    /// return another one that was picked: `Some(None)` for none at all.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        field: Id,
        types: Option<&DatapointTypes>,
        suggested: &[String],
        chosen: Option<&str>,
    ) -> Option<Option<String>> {
        let text = chosen.map_or_else(|| texts().not_chosen.to_owned(), |id| label(types, id));
        let mut picked = None;

        let combo = ComboBox::from_id_salt("data type")
            .selected_text(text)
            .width(ui.available_width())
            .truncate()
            // The list inside scrolls, and the search field stays above it.
            .height(LIST_HEIGHT + 60.0)
            .close_behavior(PopupCloseBehavior::CloseOnClickOutside);
        let shown = combo.show_ui(ui, |ui| {
            picked = self.show_list(ui, types, suggested, chosen);

            if picked.is_some() {
                ui.close();
            }
        });

        self.is_open = shown.inner.is_some();
        shown.response.labelled_by(field);

        picked.filter(|id| id.as_deref() != chosen)
    }

    fn show_list(
        &mut self,
        ui: &mut Ui,
        types: Option<&DatapointTypes>,
        suggested: &[String],
        chosen: Option<&str>,
    ) -> Option<Option<String>> {
        ui.set_width(LIST_WIDTH);
        let is_new = !std::mem::replace(&mut self.is_open, true);
        if is_new {
            self.search.clear();
        }

        // Taken before the search field sees them. Enter would also be for
        // the dialog behind the list.
        let (up, down, enter) = ui.input_mut(|input| {
            let mut pressed = |key| input.consume_key(Modifiers::NONE, key);

            (pressed(Key::ArrowUp), pressed(Key::ArrowDown), pressed(Key::Enter))
        });

        let search =
            TextEdit::singleline(&mut self.search).hint_text(texts().search_data_type).desired_width(f32::INFINITY);
        let search = search.ui(ui);
        search.widget_info(|| WidgetInfo::text_edit(true, "", &self.search, texts().search_data_type));
        if is_new {
            search.request_focus();
        }
        ui.add_space(4.0);

        let lines = lines(types, &self.search, suggested);
        let choices: Vec<usize> = (0..lines.len()).filter(|&line| matches!(lines[line], Line::Choice { .. })).collect();
        let place_of = |line: usize| choices.iter().position(|&choice| choice == line).unwrap_or_default();

        // Start where the chosen type is, and from the top with every search.
        let mut reveals = is_new || search.changed();
        if is_new {
            let is_chosen = |line: &Line| matches!(line, Line::Choice { id, .. } if id.as_deref() == chosen);
            self.current = lines.iter().position(is_chosen).unwrap_or_default();
        } else if search.changed() {
            self.current = choices.first().copied().unwrap_or_default();
        } else if up || down {
            let place = place_of(self.current);
            let place = if down { place + 1 } else { place.saturating_sub(1) };
            self.current = choices.get(place).or(choices.last()).copied().unwrap_or_default();
            reveals = true;
        }

        if types.is_none_or(|types| types.main_types().is_empty()) {
            ui.weak(texts().no_data_types);
        } else if choices.is_empty() {
            ui.weak(texts().no_row_matches);
        }

        let mut picked = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        ScrollArea::vertical().id_salt("types").max_height(LIST_HEIGHT).auto_shrink([false, true]).show_rows(
            ui,
            ROW_HEIGHT,
            lines.len(),
            |ui, in_sight| {
                if reveals {
                    scroll_to_row(ui, in_sight.start, self.current, ROW_HEIGHT);
                }

                for index in in_sight {
                    if let Some(id) = show_line(ui, &lines[index], index == self.current, chosen) {
                        picked = Some(id);
                    }
                }
            },
        );

        match lines.get(self.current) {
            Some(Line::Choice { id, .. }) if enter => Some(id.clone()),
            _ => picked,
        }
    }
}

/// Returns the type of the line when it is clicked.
fn show_line(ui: &mut Ui, line: &Line, is_current: bool, chosen: Option<&str>) -> Option<Option<String>> {
    let palette = Palette::from_ui(ui);
    let size = vec2(ui.available_width(), ROW_HEIGHT);
    let body = TextStyle::Body.resolve(ui.style());

    let (id, text, name) = match line {
        Line::Heading(text) => {
            let (area, _) = ui.allocate_exact_size(size, Sense::hover());
            let mut font = body;
            font.family = bold_family();
            let at = pos2(area.left() + 4.0, area.center().y);
            ui.painter().text(at, Align2::LEFT_CENTER, text, font, palette.text_weak);

            return None;
        }
        Line::Choice { id, text, name } => (id, text, name),
    };
    let is_chosen = id.as_deref() == chosen;

    let (area, response) = ui.allocate_exact_size(size, Sense::click());
    response.widget_info(|| WidgetInfo::selected(accesskit::Role::ListBoxOption, true, is_chosen, text));

    if is_current || response.hovered() {
        ui.painter().rect_filled(area, 2.0, if is_current { palette.selected } else { palette.hovered });
    }

    let small = TextStyle::Small.resolve(ui.style());
    let right = pos2(area.right() - 8.0, area.center().y);
    let name = ui.painter().text(right, Align2::RIGHT_CENTER, name, small, palette.text_weak);

    let left = area.left() + 16.0;
    let width = (name.left() - 8.0 - left).max(0.0);
    let text = WidgetText::from(text).into_galley(ui, Some(TextWrapMode::Truncate), width, TextStyle::Body);
    let colour = if is_chosen { palette.accent } else { palette.text };
    ui.painter().galley(pos2(left, area.center().y - text.size().y / 2.0), text, colour);

    response.clicked().then(|| id.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::language::{Language, set_language};

    fn types() -> DatapointTypes {
        let subtype = |main, number, name, text| {
            format!(
                "<DatapointSubtype Id=\"DPST-{main}-{number}\" Number=\"{number}\" Name=\"{name}\" Text=\"{text}\"/>"
            )
        };
        let main = |number, text, subtypes: String| {
            format!(
                "<DatapointType Id=\"DPT-{number}\" Number=\"{number}\" Text=\"{text}\"><DatapointSubtypes>{subtypes}\
                 </DatapointSubtypes></DatapointType>"
            )
        };
        let bits = subtype(1, 1, "DPT_Switch", "switch") + &subtype(1, 8, "DPT_UpDown", "up/down");
        let floats = subtype(9, 1, "DPT_Value_Temp", "temperature (°C)");

        format!(
            "<KNX xmlns=\"http://knx.org/xml/project/23\"><MasterData Version=\"1\"><DatapointTypes>{}{}\
             </DatapointTypes></MasterData></KNX>",
            main(1, "1-bit", bits),
            main(9, "2-byte float value", floats)
        )
        .parse()
        .expect("the document is valid")
    }

    /// The types that `search` offers, in their order.
    fn offered(search: &str) -> Vec<String> {
        set_language(Language::English);
        let ids = lines(Some(&types()), search, &[]).into_iter().filter_map(|line| match line {
            Line::Choice { id, .. } => id,
            Line::Heading(_) => None,
        });

        ids.collect()
    }

    #[test]
    fn a_search_finds_numbers_texts_names_and_the_main_type() {
        assert_eq!(offered(""), ["1.001", "1.008", "9.001"]);
        assert_eq!(offered("9."), ["9.001"]);
        assert_eq!(offered("SWITCH"), ["1.001"]);
        assert_eq!(offered("updown"), ["1.008"]);
        assert_eq!(offered("float temp"), ["9.001"]);
        assert!(offered("blind").is_empty());
    }

    #[test]
    fn a_number_can_be_typed_that_the_list_does_not_have() {
        assert_eq!(offered("1.8"), ["1.008"]);
        assert_eq!(offered("1.0"), ["1.001", "1.008", "1.000"], "it may go on");
        assert_eq!(offered("60001.12"), ["60001.012"]);
        assert_eq!(offered("14.1200"), ["14.1200"]);

        for no_type in ["65536.1", "1.65536", "+1.1", "1.", ".1", "1.1.1"] {
            assert_eq!(typed_id(no_type), None, "{no_type}");
        }
    }

    #[test]
    fn the_types_of_linked_objects_go_first() {
        set_language(Language::English);
        let lines = lines(Some(&types()), "", &["9.001".to_owned()]);

        let is_choice =
            |line: &Line, wanted: Option<&str>| matches!(line, Line::Choice { id, .. } if id.as_deref() == wanted);
        assert!(is_choice(&lines[0], None));
        assert_eq!(lines[1], Line::Heading(texts().of_linked_objects.to_owned()));
        assert!(is_choice(&lines[2], Some("9.001")));
    }
}
