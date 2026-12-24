//! What datapoint types are called, and the list to choose one from.
//!
//! The names come from the Master Data at hand. There may be none, and a
//! project may use a type that it does not have: one of a manufacturer, or a
//! newer one. So a type can also be typed as its number.

use eframe::egui::{Id, Ui};
use zweidraehte_ets_files::runtime::{ProductDptReference, ProductDptReferences};
use zweidraehte_ets_files::vocabulary::{DatapointTypes, Subtype};

use crate::language::{language, texts};
use crate::picker::{Line, Look, Picker};
use crate::table::Cell;

// ================================================================================
// Names
// ================================================================================

fn text_of(subtype: &Subtype) -> &str {
    subtype.text.in_language(language().product_tag())
}

/// `id`, which is spelled as in a project, with what it is: `1.001 switch`, or
/// `1.* 1-bit` for the main type alone.
pub fn label(types: Option<&DatapointTypes>, id: &str) -> String {
    if let Ok(number) = id.parse() {
        return match types.and_then(|types| types.find_main(number)) {
            Some(main) => format!("{id}.* {}", main.text.in_language(language().product_tag())),
            None => format!("{id}.*"),
        };
    }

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
    numbers(product).map_or_else(|| product.to_owned(), |numbers| numbers.to_string())
}

/// The label in a table, where types sort by their numbers.
pub fn cell(types: Option<&DatapointTypes>, id: &str) -> Cell {
    let main = id.split('.').next().and_then(|main| main.parse::<u32>().ok());
    let subtype = numbers(id).and_then(|numbers| numbers.subtype).unwrap_or_default();

    match main {
        Some(main) => Cell::numbered(main << 16 | u32::from(subtype), label(types, id)),
        None => Cell::text(id),
    }
}

/// The type whose number was typed, spelled as in a project. The zeros in
/// front of the subtype can be left out, and so can the subtype.
fn typed_id(text: &str) -> Option<String> {
    let number = |digits: &str| {
        let is_number = !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());

        digits.parse::<u16>().ok().filter(|_| is_number)
    };
    let numbers = match text.trim().split_once('.') {
        Some((main, "*")) => ProductDptReference { main: number(main)?, subtype: None },
        Some((main, subtype)) => ProductDptReference { main: number(main)?, subtype: Some(number(subtype)?) },
        None => ProductDptReference { main: number(text.trim())?, subtype: None },
    };

    Some(numbers.to_string())
}

// ================================================================================
// The list
// ================================================================================

/// The lines for what is typed into the search field. `suggested` are the
/// types that the objects linked with the group address have. A line without a
/// type stands for none at all, and what the standard calls a type is its
/// detail.
fn lines(types: Option<&DatapointTypes>, search: &str, suggested: &[String]) -> Vec<Line<Option<String>>> {
    let choice = |id: &str| {
        let subtype = types.and_then(|types| types.find(id));
        let name = subtype.map(|subtype| subtype.name.clone()).unwrap_or_default();

        Line::Choice { key: Some(id.to_owned()), text: label(types, id), detail: name }
    };
    let mut lines = Vec::new();

    if search.trim().is_empty() {
        lines.push(Line::Choice { key: None, text: texts().not_chosen.to_owned(), detail: String::new() });

        if !suggested.is_empty() {
            lines.push(Line::Heading(texts().of_linked_objects.to_owned()));
            lines.extend(suggested.iter().map(|id| choice(id)));
        }
    }

    // A number that was typed in full goes first, or last where nobody knows
    // it: it may be the beginning of a longer one that is in the list.
    let typed = typed_id(search);
    let is_known = |id: &String| {
        types.is_some_and(|types| match id.parse() {
            Ok(main) => types.find_main(main).is_some(),
            Err(_) => types.find(id).is_some(),
        })
    };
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
        lines.push(Line::Choice { text: (texts().unknown_data_type)(&id), key: Some(id), detail: String::new() });
    }

    lines
}

/// A field that opens a list of all data types, with a search in it.
#[derive(Debug, Default)]
pub struct DataTypePicker(Picker);

const LIST_WIDTH: f32 = 460.0;

/// What the field shows before anything is picked.
/// Exhaustive by design: a field is about one type or about several.
#[derive(Debug, Clone, Copy)]
pub enum Chosen<'a> {
    One(Option<&'a str>),
    /// Several group addresses with different types.
    Several,
}

impl DataTypePicker {
    /// Draw the field with the type that is `chosen`, named by `field`, and
    /// return another one that was picked: `Some(None)` for none at all.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        field: Id,
        types: Option<&DatapointTypes>,
        suggested: &[String],
        chosen: Chosen<'_>,
    ) -> Option<Option<String>> {
        let text = match chosen {
            Chosen::One(Some(id)) => label(types, id),
            Chosen::One(None) => texts().not_chosen.to_owned(),
            Chosen::Several => texts().different_values.to_owned(),
        };
        let has_types = types.is_some_and(|types| !types.main_types().is_empty());
        let look = Look {
            text: &text,
            hint: texts().search_data_type,
            note: (!has_types).then_some(texts().no_data_types),
            list_width: LIST_WIDTH,
        };
        let chosen = match chosen {
            Chosen::One(id) => Some(id.map(str::to_owned)),
            Chosen::Several => None,
        };
        let picked = self.0.show(ui, field, &look, chosen.as_ref(), |search| lines(types, search, suggested));

        picked.filter(|id| chosen.as_ref() != Some(id))
    }
}

#[cfg(test)]
mod tests {
    use zweidraehte_ets_files::vocabulary::Vocabulary;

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

        let vocabulary: Vocabulary = format!(
            "<KNX xmlns=\"http://knx.org/xml/project/23\"><MasterData Version=\"1\"><DatapointTypes>{}{}\
             </DatapointTypes></MasterData></KNX>",
            main(1, "1-bit", bits),
            main(9, "2-byte float value", floats)
        )
        .parse()
        .expect("the document is valid");

        vocabulary.datapoint_types().clone()
    }

    /// The types that `search` offers, in their order.
    fn offered(search: &str) -> Vec<String> {
        set_language(Language::English);
        let ids = lines(Some(&types()), search, &[]).into_iter().filter_map(|line| match line {
            Line::Choice { key, .. } => key,
            Line::Heading(_) => None,
        });

        ids.collect()
    }

    #[test]
    fn a_search_finds_numbers_texts_names_and_the_main_type() {
        assert_eq!(offered(""), ["1.001", "1.008", "9.001"]);
        assert_eq!(offered("9."), ["9.001"]);
        assert_eq!(offered("9"), ["9", "9.001"], "the main type alone is one as well");
        assert_eq!(offered("9.*"), ["9", "9.001"]);
        assert_eq!(label(Some(&types()), "9"), "9.* 2-byte float value");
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

        let is_choice = |line: &Line<Option<String>>, wanted: Option<&str>| matches!(line, Line::Choice { key, .. } if key.as_deref() == wanted);
        assert!(is_choice(&lines[0], None));
        assert_eq!(lines[1], Line::Heading(texts().of_linked_objects.to_owned()));
        assert!(is_choice(&lines[2], Some("9.001")));
    }
}
