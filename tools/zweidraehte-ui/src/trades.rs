//! The trades: groups of devices by who looks after them, such as heating.
//!
//! A device can be in several trades. The tree shows a thing only once, or
//! both places would be selected together, so the devices are in the tables
//! alone.

use std::collections::BTreeSet;

use zweidraehte_editor::{ProjectEditor, Result, Session};
use zweidraehte_project::{AuthoredProject, ProjectDeviceId, RenderError, TradeDraft, TradeId, TradeTree};

use crate::columns::Column;
use crate::contents::{Content, Tab, device_tab, name_or};
use crate::details::completion_cell;
use crate::icons;
use crate::language::texts;
use crate::navigation::Item;
use crate::properties::{Change, Properties, Section};
use crate::table::{Cell, Row, Table};
use crate::tree::Node;

/// All trades. One inside another is named with what it is in.
pub fn names(project: &AuthoredProject) -> Vec<(String, TradeId)> {
    fn add(project: &AuthoredProject, trades: Vec<TradeTree>, outside: &str, names: &mut Vec<(String, TradeId)>) {
        for trade in trades {
            let name = format!("{outside}{}", label(project, &trade.id));
            let inside = format!("{name} / ");

            names.push((name, trade.id));
            add(project, trade.trades, &inside, names);
        }
    }

    let mut names = Vec::new();
    add(project, project.trade_tree(), "", &mut names);

    names
}

fn label<'a>(project: &'a AuthoredProject, id: &'a TradeId) -> &'a str {
    project.trades.get(id).map_or(id.as_str(), |trade| name_or(&trade.labels, id.as_str()))
}

/// The devices in `trade` and in the trades in it.
fn devices_in(trade: &TradeTree) -> BTreeSet<ProjectDeviceId> {
    let inner = trade.trades.iter().flat_map(devices_in);

    trade.devices.iter().cloned().chain(inner).collect()
}

fn find(trades: Vec<TradeTree>, id: &TradeId) -> Option<TradeTree> {
    trades.into_iter().find_map(|trade| if trade.id == *id { Some(trade) } else { find(trade.trades, id) })
}

// ================================================================================
// What there is to show
// ================================================================================

pub fn nodes(project: &AuthoredProject) -> Vec<Node<Item>> {
    fn node(project: &AuthoredProject, trade: TradeTree) -> Node<Item> {
        let count = devices_in(&trade).len();
        let inner = trade.trades.into_iter().map(|inner| node(project, inner)).collect();
        let label = label(project, &trade.id).to_owned();

        Node::new(Item::Trade(trade.id), icons::TRADE, label).with_count(count).with_children(inner)
    }

    project.trade_tree().into_iter().map(|trade| node(project, trade)).collect()
}

/// The tabs of one trade, or of all with `None`.
pub fn tabs(session: &Session, id: Option<&TradeId>) -> Vec<Tab> {
    let project = session.editor().project();
    let trades = match id {
        None => project.trade_tree(),
        Some(id) => {
            let Some(trade) = find(project.trade_tree(), id) else { return Vec::new() };
            let inside = devices_in(&trade);

            return vec![device_tab(session, |device| inside.contains(&device.id)), trade_tab(project, trade.trades)];
        }
    };

    let inside: BTreeSet<_> = trades.iter().flat_map(devices_in).collect();
    vec![trade_tab(project, trades), device_tab(session, |device| inside.contains(&device.id))]
}

fn trade_tab(project: &AuthoredProject, trades: Vec<TradeTree>) -> Tab {
    let columns = vec![
        Column::of_icons(),
        Column::new("name", texts().name, 240.0),
        Column::new("number", texts().number, 80.0),
        Column::new("devices", texts().devices, 80.0),
        Column::new("completion", texts().completion, 180.0),
        Column::new("description", texts().description, 160.0),
        Column::new("comment", texts().comment, 160.0).on_demand(),
        Column::new("identifier", texts().identifier, 160.0).on_demand(),
    ];

    let rows = trades.into_iter().filter_map(|tree| {
        let trade = project.trades.get(&tree.id)?;
        let count = devices_in(&tree).len();

        Some(Row {
            key: Item::Trade(tree.id).into(),
            cells: vec![
                Cell::icon(Some(icons::TRADE)),
                Cell::text(name_or(&trade.labels, trade.id.as_str())),
                Cell::text(trade.number.as_deref().unwrap_or_default()),
                Cell::numbered(count as u64, count.to_string()),
                completion_cell(trade.labels.completion),
                Cell::text(trade.labels.description.as_deref().unwrap_or_default()),
                Cell::text(trade.labels.comment.as_deref().unwrap_or_default()),
                Cell::text(trade.id.as_str()),
            ],
        })
    });

    Tab {
        title: texts().trades,
        icon: icons::TRADE,
        content: Content::Table(Box::new(Table::new("trades", columns, rows.collect()).sorted_by(1))),
    }
}

pub fn properties(project: &AuthoredProject, id: &TradeId) -> Option<Properties> {
    let trade = project.trades.get(id)?;

    let properties = Properties::default()
        .name(&trade.labels, id.as_str())
        .own_number(trade.number.as_deref())
        .completion(trade.labels.completion)
        .description_and_comment(&trade.labels)
        .shown(Section::Information, texts().identifier, id.as_str());

    Some(properties)
}

// ================================================================================
// Editing
// ================================================================================

pub fn edit(editor: &mut ProjectEditor, id: &TradeId, edit: impl FnOnce(&mut TradeDraft)) -> Result<()> {
    let trade = editor.project().trades.get(id).ok_or_else(|| RenderError::UnknownTrade(id.clone()))?;
    let mut draft = TradeDraft { id: id.clone(), labels: trade.labels.clone(), number: trade.number.clone() };
    edit(&mut draft);

    editor.edit_project((texts().changed_named)(id.as_str()), |project| project.render_trade_update(&draft))
}

/// What dropping the trade `id` onto `target` would do, which is the top with
/// `None`. Nothing where it is there already, or would be in itself.
pub fn moved(project: &AuthoredProject, id: &TradeId, target: Option<&TradeId>) -> Option<Change> {
    let is_elsewhere = project.trades.get(id)?.parent.as_ref() != target;
    let start = target.and_then(|target| project.trades.get(target));
    let mut around = std::iter::successors(start, |trade| project.trades.get(trade.parent.as_ref()?));

    (is_elsewhere && around.all(|trade| trade.id != *id)).then(|| Change::TradeParent(target.cloned()))
}
