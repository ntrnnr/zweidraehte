//! The number and the medium of a line, an area or a segment.
//!
//! The number of an area or a line is part of every individual address on it,
//! so a new one changes the addresses of devices that nobody is looking at.
//! That is asked about first, with a list of them.

use zweidraehte_editor::topology::{TopologyAction, TopologyDefaults};
use zweidraehte_editor::{Error, ProjectEditor, Session, error_message};
use zweidraehte_project::{Medium, ProjectDevice, SegmentRef};
use zweidraehte_proto::address::IndividualAddress;

use crate::contents::{device_node, medium_label, name_or};
use crate::dialog::{Question, Reason};
use crate::icons;
use crate::language::texts;
use crate::navigation::Item;
use crate::network::{edit_segment, line_draft, segment_draft};

/// The number that was typed for `item`, if it can have that.
fn parse_number(editor: &ProjectEditor, item: &Item, text: &str) -> Result<u8, String> {
    let number: u8 = text.trim().parse().map_err(|_| (texts().no_number)(text))?;
    let (low, high) = if is_segment(item) { (1, 255) } else { (0, 15) };
    if !(low..=high).contains(&number) {
        return Err((texts().between)(&low.to_string(), &high.to_string()));
    }

    let renamed = renumbered(item, item, number);
    let areas = editor.project().topology_tree();
    let is_taken = match &renamed {
        Item::Area(area) => areas.iter().any(|other| other.number == *area),
        Item::Segment(at) => editor.project().segment(*at).is_some(),
        _ => false,
    };

    if is_taken && renamed != *item { Err((texts().exists_already)(&address_of(&renamed))) } else { Ok(number) }
}

fn is_segment(item: &Item) -> bool {
    matches!(item, Item::Segment(at) if !at.is_main())
}

fn address_of(item: &Item) -> String {
    match item {
        Item::Area(area) => area.to_string(),
        Item::Segment(at) if at.is_main() => format!("{}.{}", at.area, at.line),
        Item::Segment(at) => at.to_string(),
        _ => String::new(),
    }
}

/// What `item` is called once `changed`, which is itself or something it is in,
/// has got `number`.
pub fn renumbered(item: &Item, changed: &Item, number: u8) -> Item {
    match (changed, item) {
        (Item::Area(area), Item::Area(own)) if own == area => Item::Area(number),
        (Item::Area(area), Item::Segment(at)) if at.area == *area => Item::Segment(SegmentRef { area: number, ..*at }),
        (Item::Segment(line), Item::Segment(at)) if line.is_main() && (at.area, at.line) == (line.area, line.line) => {
            Item::Segment(SegmentRef { line: number, ..*at })
        }
        (Item::Segment(segment), Item::Segment(at)) if at == segment => {
            Item::Segment(SegmentRef { segment: number, ..*at })
        }
        _ => item.clone(),
    }
}

/// What to ask before `item` gets the number in `text`: the devices whose
/// addresses change with it. `None` where there are none, or where the text is
/// no number that it can have, which is said when the edit is made.
pub fn question(session: &Session, item: &Item, text: &str) -> Option<Question> {
    let number = parse_number(session.editor(), item, text).ok()?;
    let new = renumbered(item, item, number);
    if new == *item {
        return None;
    }

    let new_address = |device: &ProjectDevice| {
        let address = device.address;
        match item {
            Item::Area(area) if device.area == *area => {
                Some(IndividualAddress::new(number, address.line(), address.device()))
            }
            Item::Segment(at) if at.is_main() && (device.area, device.line) == (at.area, at.line) => {
                Some(IndividualAddress::new(at.area, number, address.device()))
            }
            _ => None,
        }
    };

    let mut devices: Vec<&ProjectDevice> = session.editor().project().devices.values().collect();
    devices.sort_by_key(|device| device.address.0);
    let list: Vec<String> = devices
        .into_iter()
        .filter_map(|device| Some(format!("{} {} {}", device_node(device).label, icons::BECOMES, new_address(device)?)))
        .collect();

    let text = texts().renumbers_devices.to_owned();
    (!list.is_empty()).then(|| Question {
        title: (texts().renumber)(&address_of(item), &address_of(&new)),
        reasons: vec![Reason { text, list }],
        yes: texts().change,
    })
}

pub fn set_number(editor: &mut ProjectEditor, item: &Item, text: &str) -> Result<(), String> {
    let number = parse_number(editor, item, text)?;

    match item {
        Item::Area(area) => editor.apply_topology(&TopologyAction::RenumberArea { number: *area, new_number: number }),
        Item::Segment(at) if at.is_main() => {
            let action = TopologyAction::RenumberLine { area: at.area, line: at.line, new_number: number };
            editor.apply_topology(&action)
        }
        // No address has the number of a segment in it.
        Item::Segment(at) => edit_segment(editor, *at, |segment| segment.number = number),
        _ => Ok(()),
    }
    .map_err(|error| error_message(&error))
}

/// The media that a line, or the segment behind a coupler, can have.
pub fn media(at: SegmentRef) -> Vec<Medium> {
    let mut media = vec![Medium::Tp1, Medium::Rf, Medium::Pl110];
    if at.is_main() {
        media.push(Medium::Ip);
    }

    media
}

/// Give a line or a segment another medium. The domain address of the old one
/// means nothing there, so it gets one that no other line has.
pub fn set_medium(editor: &mut ProjectEditor, at: SegmentRef, medium: Medium) -> Result<(), String> {
    let project = editor.project();
    if project.segment(at).ok_or(texts().is_gone)?.medium == medium {
        return Ok(());
    }

    let defaults = TopologyDefaults::for_project(project);
    let domain = defaults.domains.iter().find(|(of, _)| *of == medium).map(|(_, domain)| *domain);

    let action = if at.is_main() {
        let mut draft = line_draft(project, at).map_err(|error| error_message(&error))?;
        draft.medium = medium;
        draft.domain = domain;
        draft.ip = defaults.ip.filter(|_| medium == Medium::Ip);

        TopologyAction::UpdateLine { area: at.area, line: at.line, draft }
    } else {
        let mut draft = segment_draft(project, at).map_err(|error| error_message(&error))?;
        draft.medium = medium;
        draft.domain = domain;

        TopologyAction::UpdateSegment { at, draft }
    };

    editor
        .check_media(&action)
        .and_then(|()| editor.apply_topology(&action))
        .map_err(|error| explain_medium(editor, &error))
}

/// Say which device does not work on a medium. That is the one mistake that
/// is easily made here.
pub fn explain_medium(editor: &ProjectEditor, error: &Error) -> String {
    if let Error::Device { device, error: reason } = error
        && let Error::MediumMismatch { medium, .. } = &**reason
        && let Some(device) = editor.project().devices.get(device)
    {
        return (texts().not_on_medium)(name_or(&device.labels, device.id.as_str()), medium_label(*medium));
    }

    error_message(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_in_a_line_or_an_area_is_renumbered_with_it() {
        let line = Item::Segment(SegmentRef::main(1, 2));
        let segment = Item::Segment(SegmentRef { area: 1, line: 2, segment: 3 });

        assert_eq!(renumbered(&line, &line, 5), Item::Segment(SegmentRef::main(1, 5)));
        assert_eq!(renumbered(&segment, &line, 5), Item::Segment(SegmentRef { area: 1, line: 5, segment: 3 }));
        assert_eq!(renumbered(&segment, &segment, 5), Item::Segment(SegmentRef { area: 1, line: 2, segment: 5 }));
        assert_eq!(renumbered(&line, &Item::Area(1), 5), Item::Segment(SegmentRef::main(5, 2)));

        assert_eq!(renumbered(&line, &segment, 5), line);
        assert_eq!(renumbered(&line, &Item::Area(2), 5), line);
        assert_eq!(renumbered(&line, &Item::Segment(SegmentRef::main(2, 2)), 5), line);
    }
}
