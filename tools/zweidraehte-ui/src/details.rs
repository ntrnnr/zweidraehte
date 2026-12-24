//! What a project keeps for its reader besides names: its own information and
//! tasks, how far the work has come, what a room is used for, and what the
//! user calls a group object. No device is loaded with any of it.

use zweidraehte_editor::product::ComObjectRow;
use zweidraehte_editor::{Error, ProjectEditor, Result};
use zweidraehte_project::{
    AuthoredProject, Completion, GroupAddressStyle, ObjectTexts, ProjectDevice, ProjectDeviceId, ProjectInformation,
    RenderError, SegmentRef, Space, SpaceId, Task, TradeId,
};

use crate::columns::Column;
use crate::contents::{Content, Tab, segments};
use crate::icons;
use crate::language::texts;
use crate::navigation::Item;
use crate::properties::{Change, Properties, Request, Section, Switch, TextField, Value};
use crate::structure::Addition;
use crate::table::{Cell, Row, Table};
use crate::trades;

// ================================================================================
// Words
// ================================================================================

fn completion_label(completion: Completion) -> &'static str {
    match completion {
        Completion::Undefined => texts().not_chosen,
        Completion::Editing => texts().editing,
        Completion::FinishedDesign => texts().finished_design,
        Completion::FinishedCommissioning => texts().finished_commissioning,
        Completion::Tested => texts().tested,
        Completion::Accepted => texts().accepted,
        Completion::Locked => texts().locked,
    }
}

/// The same for a table, in which most rows say nothing.
pub fn completion_cell(completion: Completion) -> Cell {
    Cell::text(if completion == Completion::Undefined { "" } else { completion_label(completion) })
}

fn style_label(style: GroupAddressStyle) -> &'static str {
    match style {
        GroupAddressStyle::ThreeLevel => texts().three_level,
        GroupAddressStyle::TwoLevel => texts().two_level,
        GroupAddressStyle::Free => texts().free_level,
    }
}

/// What a room can be used for, as KNX tags it. These are the ones ETS has.
///
/// Older projects have the number in the Master Data instead: `SU-1` is the
/// first of them, and so on.
pub const USAGES: [&str; 27] = [
    "kitchen",
    "bedroom",
    "staircase",
    "livingRoom",
    "diningRoom",
    "nursery",
    "bathroom",
    "hall",
    "hallway",
    "utilityRoom",
    "office",
    "meetingRoom",
    "garage",
    "terrace",
    "garden",
    "parking",
    "storeRoom",
    "pool",
    "wellness",
    "restroom",
    "technicalRoom",
    "dressingRoom",
    "gym",
    "multimediaRoom",
    "homeCinema",
    "entrance",
    "balcony",
];

/// What `usage` means, or its identifier where that is not known.
pub fn usage_label(usage: &str) -> &str {
    let by_tag = || {
        let tag = usage.strip_prefix("tag:")?;
        USAGES.iter().position(|known| *known == tag)
    };
    let by_number = || usage.strip_prefix("SU-")?.parse::<usize>().ok()?.checked_sub(1);

    by_tag().or_else(by_number).and_then(|index| texts().usages.get(index).copied()).unwrap_or(usage)
}

// ================================================================================
// Properties
// ================================================================================

impl Properties {
    pub fn completion(self, completion: Completion) -> Self {
        let options =
            Completion::ALL.iter().map(|other| (completion_label(*other).to_owned(), Change::Completion(*other)));

        self.choice(Section::Settings, texts().completion, options.collect(), completion_label(completion))
    }

    pub fn own_number(self, number: Option<&str>) -> Self {
        self.text(texts().number, TextField::OwnNumber, number.unwrap_or_default(), "")
    }
}

/// What the project says about itself. `name` is that of its file, which
/// stands in where it has no other.
pub fn project_properties(project: &AuthoredProject, name: &str) -> Properties {
    let information = &project.information;
    let text = |text: &Option<String>| text.clone().unwrap_or_default();
    // The time that ETS puts behind a date says nothing to anybody.
    let day = |date: &Option<String>| text(date).split('T').next().unwrap_or_default().to_owned();
    let styles =
        GroupAddressStyle::ALL.iter().map(|style| (style_label(*style).to_owned(), Change::GroupAddressStyle(*style)));
    let add_task = (icons::ADD, texts().add_task, Request::Add(Addition::Task));

    Properties::default()
        .text(texts().name, TextField::Name, text(&information.labels.name), name)
        .text(texts().project_number, TextField::OwnNumber, text(&information.number), "")
        .text(texts().contract, TextField::Contract, text(&information.contract), "")
        .completion(information.labels.completion)
        .text(texts().start, TextField::Start, day(&information.start), "2026-01-31")
        .text(texts().end, TextField::End, day(&information.end), "2026-12-24")
        .choice(
            Section::Settings,
            texts().address_style,
            styles.collect(),
            style_label(information.group_address_style),
        )
        .push(Section::Settings, texts().tasks, Value::Buttons(vec![add_task]))
        .description_and_comment(&information.labels)
}

/// What a space is used for, and where new devices in it go.
pub fn space_properties(properties: Properties, project: &AuthoredProject, space: &Space) -> Properties {
    let details = &space.details;

    let mut usages: Vec<_> = USAGES
        .iter()
        .zip(texts().usages)
        .map(|(tag, label)| (label.to_owned(), Change::Usage(Some(format!("tag:{tag}")))))
        .collect();
    usages.sort_by_key(|(label, _)| label.to_lowercase());
    usages.insert(0, (texts().not_chosen.to_owned(), Change::Usage(None)));
    let usage = details.usage.as_deref().map_or(texts().not_chosen, usage_label);

    // A device is put onto a segment by hand, as that is behind a coupler.
    let on_line = |at: SegmentRef| Some((at.area, at.line));
    let lines = segments(project).into_iter().filter(|(_, at)| at.is_main()).map(|(name, at)| (name, on_line(at)));
    let lines: Vec<_> = std::iter::once((texts().not_chosen.to_owned(), None)).chain(lines).collect();
    let line = lines.iter().find(|(_, line)| *line == details.default_line).map(|(name, _)| name.clone());
    // One that the project does not have any more is still what it says.
    let line = line.or_else(|| details.default_line.map(|(area, line)| format!("{area}.{line}")));
    let lines = lines.into_iter().map(|(name, line)| (name, Change::DefaultLine(line))).collect();

    properties.own_number(details.number.as_deref()).choice(Section::Settings, texts().usage, usages, usage).choice(
        Section::Settings,
        texts().default_line,
        lines,
        line.unwrap_or_default(),
    )
}

/// Whether a device is defective, and the trades it belongs to.
pub fn device_properties(properties: Properties, project: &AuthoredProject, device: &ProjectDevice) -> Properties {
    let is_broken = device.details.is_broken;
    let broken = Switch::new(texts().broken, is_broken, Change::Broken(!is_broken));

    let mut switches = Vec::new();
    for (name, id) in trades::names(project) {
        let is_member = device.details.trades.contains(&id);
        switches.push(Switch::new(name, is_member, Change::Trade(id, !is_member)));
    }

    let properties = properties.completion(device.labels.completion).push(
        Section::Settings,
        texts().condition,
        Value::Switches(vec![broken]),
    );
    if switches.is_empty() {
        properties
    } else {
        properties.push(Section::Settings, texts().trades, Value::Switches(switches))
    }
}

/// What the project calls a group object, with what its product does as the
/// hint: that is what counts while nothing is entered.
pub fn object_properties(properties: Properties, texts_of: &ObjectTexts, object: &ComObjectRow) -> Properties {
    let text = |text: &Option<String>| text.clone().unwrap_or_default();

    properties
        .text(texts().name, TextField::Name, text(&texts_of.name), &object.name)
        .text(texts().function, TextField::ObjectFunction, text(&texts_of.function), &object.function)
        .text(texts().description, TextField::Description, text(&texts_of.description), "")
}

// ================================================================================
// Tasks
// ================================================================================

/// The list of what is to be done.
pub fn task_tab(project: &AuthoredProject) -> Tab {
    let columns = vec![
        Column::of_icons(),
        Column::new("task", texts().task, 360.0),
        Column::new("about", texts().task_about, 200.0),
    ];

    let rows = project.information.tasks.iter().enumerate().map(|(index, task)| Row {
        key: Item::Task(index).into(),
        cells: vec![
            Cell::numbered_icon(task.is_done.into(), if task.is_done { icons::DONE_TASK } else { icons::TASK }),
            Cell::text(&task.text),
            Cell::text(task.about.as_deref().unwrap_or_default()),
        ],
    });

    Tab {
        title: texts().tasks,
        icon: icons::TASK,
        content: Content::Table(Box::new(Table::new("tasks", columns, rows.collect()))),
    }
}

pub fn task_properties(task: &Task) -> Properties {
    Properties::default()
        .text(texts().task, TextField::Name, &task.text, "")
        .text(texts().task_about, TextField::TaskAbout, task.about.as_deref().unwrap_or_default(), "")
        .push(
            Section::Settings,
            texts().condition,
            Value::Switches(vec![Switch::new(texts().is_done, task.is_done, Change::TaskDone(!task.is_done))]),
        )
}

pub fn edit_task(editor: &mut ProjectEditor, index: usize, edit: impl FnOnce(&mut Task)) -> Result<()> {
    edit_information(editor, |information| {
        if let Some(task) = information.tasks.get_mut(index) {
            edit(task);
        }
    })
}

// ================================================================================
// Editing
// ================================================================================

/// Change what the project says about itself.
pub fn edit_information(editor: &mut ProjectEditor, edit: impl FnOnce(&mut ProjectInformation)) -> Result<()> {
    let mut information = editor.project().information.clone();
    edit(&mut information);

    editor.edit_project((texts().changed_named)(texts().project_files), |project| {
        project.render_information_update(&information)
    })
}

/// A date that was typed: nothing, or one as in `2026-01-31`.
///
/// `known` is what the project has. Where the day stays the same so does the
/// time behind it.
pub fn date(text: &str, known: Option<&str>) -> core::result::Result<Option<String>, String> {
    if text.is_empty() {
        return Ok(None);
    }
    if let Some(known) = known
        && known.split('T').next() == Some(text)
    {
        return Ok(Some(known.to_owned()));
    }

    // Written as it was read, `2026-1-31` gets its zero.
    let date = text.parse::<chrono::NaiveDate>().map_err(|_| (texts().no_date)(text))?;
    Ok(Some(date.to_string()))
}

pub fn set_condition(
    editor: &mut ProjectEditor,
    id: &ProjectDeviceId,
    edit: impl FnOnce(&mut Option<String>, &mut bool),
) -> Result<()> {
    let device = editor.project().devices.get(id).ok_or_else(|| Error::UnknownDevice(id.clone()))?;
    let (mut hints, mut is_broken) = (device.details.installation_hints.clone(), device.details.is_broken);
    edit(&mut hints, &mut is_broken);

    editor.edit_project((texts().changed_named)(id.as_str()), |project| {
        project.render_device_condition_update(id, hints.as_deref(), is_broken)
    })
}

pub fn set_membership(editor: &mut ProjectEditor, id: &ProjectDeviceId, trade: &TradeId, is_in: bool) -> Result<()> {
    editor.edit_project((texts().changed_named)(id.as_str()), |project| {
        project.render_trade_membership(std::slice::from_ref(id), trade, is_in)
    })
}

/// Change what the project calls an object. A text that is the same as that of
/// the product says nothing, and is not kept.
pub fn edit_object_texts(
    editor: &mut ProjectEditor,
    id: &ProjectDeviceId,
    number: u16,
    edit: impl FnOnce(&mut ObjectTexts),
) -> Result<()> {
    let device = editor.project().devices.get(id).ok_or_else(|| Error::UnknownDevice(id.clone()))?;
    let mut own = device.objects.get(&number).map(|object| object.texts.clone()).unwrap_or_default();
    edit(&mut own);

    let rows = editor.device(id).map(|product| &product.view().com_object_rows);
    if let Some(object) = rows.and_then(|rows| rows.iter().find(|object| object.number == number)) {
        own.name.take_if(|name| *name == object.name);
        own.function.take_if(|function| *function == object.function);
    }

    editor.set_object_texts(id, (texts().changed_object)(&number.to_string(), id.as_str()), number, own)
}

/// The line that new devices in `space` go onto: its own, or that of the
/// nearest space around it that names one.
pub fn default_line(project: &AuthoredProject, space: &SpaceId) -> Option<SegmentRef> {
    let mut spaces =
        std::iter::successors(project.spaces.get(space), |space| project.spaces.get(space.parent.as_ref()?));
    let (area, line) = spaces.find_map(|space| space.details.default_line)?;

    Some(SegmentRef::main(area, line)).filter(|at| project.segment(*at).is_some())
}

/// Nothing refers to a task, so its place in the list is what tells it from the
/// others.
pub fn remove_task(project: &AuthoredProject, index: usize) -> core::result::Result<String, RenderError> {
    let mut information = project.information.clone();
    if index < information.tasks.len() {
        information.tasks.remove(index);
    }

    project.render_information_update(&information)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::language::{Language, set_language};

    #[test]
    fn a_usage_has_the_same_name_however_it_is_written() {
        set_language(Language::English);
        assert_eq!(usage_label("tag:kitchen"), "Kitchen");
        assert_eq!(usage_label("SU-1"), "Kitchen");
        assert_eq!(usage_label("tag:balcony"), "Balcony");
        assert_eq!(usage_label("SU-27"), "Balcony");

        for unknown in ["tag:barn", "SU-0", "SU-28", "SU-", "barn"] {
            assert_eq!(usage_label(unknown), unknown);
        }
    }

    #[test]
    fn a_date_is_checked_and_keeps_its_time() {
        set_language(Language::English);
        assert_eq!(date("", Some("2026-01-31")), Ok(None));
        assert_eq!(date("2026-1-5", None), Ok(Some("2026-01-05".to_owned())));

        let known = Some("2026-01-31T10:00:00Z");
        assert_eq!(date("2026-01-31", known), Ok(known.map(str::to_owned)));
        assert_eq!(date("2026-02-01", known), Ok(Some("2026-02-01".to_owned())));

        for wrong in ["31.01.2026", "2026-02-30", "soon"] {
            assert!(date(wrong, None).is_err(), "{wrong}");
        }
    }
}
