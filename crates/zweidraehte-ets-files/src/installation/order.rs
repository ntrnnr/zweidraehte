//! Where the modules of an application program are written.

use std::collections::BTreeMap;

use quick_xml::Reader;
use quick_xml::events::Event;

use crate::element::DocumentError;

/// For each module that `program` instantiates, by its identifier: where the
/// repetitions around it are, from the outermost one inwards, and then the
/// module itself. These are the elements of an
/// [`EtsRound`](super::EtsRound).
///
/// `program` is the XML of an application program. A module inside the
/// definition of another one has its place in that definition, and nothing of
/// the outer one with it.
pub fn module_places(program: &str) -> Result<BTreeMap<String, Vec<u32>>, DocumentError> {
    /// An element that is open, in the dynamic part of the program or of a
    /// module definition.
    struct Open {
        place: u32,
        is_repeat: bool,
    }

    let mut reader = Reader::from_str(program.trim_start_matches('\u{feff}'));
    let mut places = BTreeMap::new();
    let mut open: Vec<Open> = Vec::new();
    let mut last = 0;

    loop {
        let event = reader.read_event()?;
        match &event {
            Event::Start(start) | Event::Empty(start) => {
                let name = start.local_name();
                if open.is_empty() {
                    if name.as_ref() == b"Dynamic" && matches!(event, Event::Start(_)) {
                        last = 0;
                        open.push(Open { place: 0, is_repeat: false });
                    }
                    continue;
                }

                last += 1;
                if name.as_ref() == b"Module"
                    && let Some(id) = start.try_get_attribute("Id")?
                {
                    let repeats = open.iter().filter(|element| element.is_repeat).map(|element| element.place);
                    places.insert(id.unescape_value()?.into_owned(), repeats.chain([last]).collect());
                }
                if matches!(event, Event::Start(_)) {
                    open.push(Open { place: last, is_repeat: name.as_ref() == b"Repeat" });
                }
            }
            Event::End(_) => {
                open.pop();
            }
            Event::Eof => return Ok(places),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_module_has_the_places_of_its_repetitions() {
        let program = r#"<ApplicationProgram>
            <ModuleDefs><ModuleDef Id="MD-1"><Dynamic><Channel><Module Id="MD-1_M-1"/></Channel></Dynamic></ModuleDef></ModuleDefs>
            <Dynamic>
                <Module Id="M-1"><NumericArg RefId="A-1" Value="1"/></Module>
                <Repeat Id="X-1"><choose><when><Repeat Id="X-2"><Module Id="M-2"/></Repeat></when></choose><Module Id="M-3"/></Repeat>
            </Dynamic>
        </ApplicationProgram>"#;

        let places = module_places(program).expect("the program is complete");

        let expected = [("M-1", vec![1]), ("M-2", vec![3, 6, 7]), ("M-3", vec![3, 8]), ("MD-1_M-1", vec![2])];
        assert_eq!(places, expected.map(|(id, places)| (id.to_owned(), places)).into());
    }
}
