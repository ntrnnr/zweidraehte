//! UI rendering for the KNX TUI viewer.

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Gauge, List, ListItem, ListState, Paragraph, Row, Table, Wrap};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
use zweidraehte_project::{DeviceProgrammingStatus, format_serial};

#[cfg(feature = "images")]
use ratatui_image::{FilterType, Resize, StatefulImage, protocol::StatefulProtocol};

#[cfg(test)]
use crate::app::keep_selection_visible;
use crate::app::{
    App, ContentItem, CredentialForm, DetailField, EditMode, Focus, MainTab, OperationUi, ParameterTable,
    ProgrammingTarget, Recorded, RoutingForm, WidgetType,
};
use crate::catalog_view::{CatalogAddField, CatalogDialogMode, ProjectCatalogDialog};
use crate::project_view::ProjectNavigationTarget;
use zweidraehte_commissioning::interface::Refusal;
use zweidraehte_editor::Prompt;
use zweidraehte_editor::interface::interface_label;
use zweidraehte_editor::worker::{DeviceTask, OperationRequest, ProgrammingOperation, UnloadScope};

const NON_DEFAULT_BACKGROUND: Color = Color::Rgb(165, 155, 105);
const SELECTED_NON_DEFAULT_BACKGROUND: Color = Color::Rgb(190, 178, 120);
const PARAMETER_LABEL_PREFIX_WIDTH: usize = 2;
const PARAMETER_COLUMN_GAP: usize = 2;

/// Render the application UI.
pub fn render(frame: &mut Frame, app: &mut App) {
    // Rebuild any view an earlier edit left stale, but only for the tab
    // about to be drawn.
    app.ensure_tab_data();

    let outer_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(10),
            Constraint::Length(2), // Status bar
        ])
        .split(frame.area());

    let editor_area = if app.project_navigation().is_some() {
        let left = responsive_left_width(app.pane_layout().project_width, outer_chunks[0].width, 24, 40);
        let columns = Layout::horizontal([Constraint::Length(left), Constraint::Min(1)]).split(outer_chunks[0]);
        render_project_navigation(frame, columns[0], app);
        columns[1]
    } else {
        outer_chunks[0]
    };

    let main_chunks = Layout::vertical([Constraint::Length(3), Constraint::Min(7)]).split(editor_area);

    render_tabs(frame, main_chunks[0], app);

    match app.navigation().current_tab {
        MainTab::Parameters => render_parameters_view(frame, main_chunks[1], app),
        MainTab::CommObjects => render_comm_objects_view(frame, main_chunks[1], app),
        MainTab::Memory => render_memory_view(frame, main_chunks[1], app),
        MainTab::Procedure => render_procedure_view(frame, main_chunks[1], app),
    }

    render_status(frame, outer_chunks[1], app);

    // Render edit popup if in edit mode
    if let EditMode::EnumDropdown { options, selected_idx, scroll_offset, .. } = &app.navigation().edit_mode {
        render_dropdown_popup(frame, options, *selected_idx, *scroll_offset, "Select Value");
    }

    if let EditMode::LanguageSelect { options, selected_idx, scroll_offset } = &app.navigation().edit_mode {
        let labels: Vec<(i64, String)> = options.iter().enumerate().map(|(i, (_, l))| (i as i64, l.clone())).collect();
        render_dropdown_popup(frame, &labels, *selected_idx, *scroll_offset, "Select Language");
    }

    if app.project_overview().is_some() {
        render_project_overview(frame, app);
    }

    if app.key_editor().is_some() {
        render_key_editor(frame, app);
    }

    if let Some(dialog) = app.catalog_dialog_mut() {
        render_project_catalog(frame, dialog);
    }

    if app.operations().programming_dialog().is_some() {
        render_programming_dialog(frame, app);
    }

    if app.operations().unload_confirmation().is_some() {
        render_unload_confirmation(frame, app);
    }

    if app.operations().device_task_menu().is_some() {
        render_device_task_menu(frame, app);
    }

    if app.operations().interface_menu_active() {
        render_interface_menu(frame, app.operations(), app.interface_in_use());
    }

    if let Some(form) = app.topology_form() {
        render_topology_form(frame, form);
    }

    if let Some(deletion) = app.topology_deletion() {
        render_topology_deletion(frame, deletion);
    }

    if let Some(dialog) = app.network_dialog() {
        render_network_dialog(frame, dialog);
    }

    if let Some(scroll) = app.help_scroll() {
        render_help(frame, scroll);
    }

    if let Some(scroll) = app.messages_scroll() {
        render_messages(frame, app, scroll);
    }

    // The operation popup outranks everything.
    if app.operation().is_some() {
        render_operation_popup(frame, app);

        // Except for the chooser that answers it.
        if app.operations().interface_menu_active() {
            render_interface_menu(frame, app.operations(), None);
        }
    }

    // Startup status calculation owns the terminal until the complete view is
    // ready. It cannot race a download because keyboard input is blocked.
    if app.startup_status().is_some() {
        render_startup_status_popup(frame, app);
    }
}

fn render_project_navigation(frame: &mut Frame, area: Rect, app: &App) {
    let navigation = app.project_navigation().expect("project navigation presence checked");
    let focused = app.navigation().focus == Focus::Project;

    let topology_percent = app.pane_layout().topology_percent;
    let sections =
        Layout::vertical([Constraint::Percentage(topology_percent), Constraint::Percentage(100 - topology_percent)])
            .split(area);

    let border = if focused { Color::Yellow } else { Color::DarkGray };

    let topology_block =
        Block::default().borders(Borders::ALL).border_style(Style::default().fg(border)).title(" Topology ");
    let topology_inner = topology_block.inner(sections[0]);
    frame.render_widget(topology_block, sections[0]);

    let selected = navigation.selected_target();
    let selected_topology_row = navigation.topology.iter().position(|row| selected == Some(&row.target));
    let topology = navigation
        .topology
        .iter()
        .map(|row| {
            let is_selected = selected == Some(&row.target);
            let is_active = row.device() == Some(&navigation.active_device);

            let style = if is_selected && focused {
                Style::default().bg(Color::DarkGray).fg(Color::White)
            } else if row.device().is_none() {
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else if row.inactive {
                Style::default().fg(Color::Gray).add_modifier(Modifier::DIM)
            } else if is_active {
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };

            let marker = if is_active {
                "● "
            } else if row.device().is_some() {
                "  "
            } else {
                ""
            };

            let secured = row.device().is_some_and(|device| app.project_device_secured(device));
            let device_line = Line::from(Span::styled(
                format!("{}{}{}{}", "  ".repeat(row.depth), marker, row.label, if secured { " 🔒" } else { "" }),
                style,
            ));

            if row.inactive {
                return ListItem::new(device_line);
            }

            let Some(device) = row.device() else { return ListItem::new(device_line) };

            let status = app.project_programming_status(device);
            let unbuildable = app.project_unbuildable_reason(device);
            let mut lines = vec![
                device_line,
                programming_status_line_with_requirements(row.depth + 2, status, unbuildable.is_some()),
            ];

            // A width only the device can say, assumed until a load or a
            // comparison asks it; `w` chooses the other one.
            if let Some(size) = app.project_assumed_entry_width(device) {
                lines.push(Line::from(Span::styled(
                    format!("{}Association rows: {size} octets, assumed (w)", "  ".repeat(row.depth + 2)),
                    Style::default().fg(Color::Gray).add_modifier(Modifier::DIM),
                )));
            }

            if let Some(reason) = unbuildable {
                // A list item does not wrap, and the reason is usually
                // longer than the pane is wide: wrap it here, each line
                // indented under the device.
                let indent = "  ".repeat(row.depth + 2);
                let width = usize::from(topology_inner.width);
                lines.extend(
                    wrap_indented(&format!("Needs: {reason}"), &indent, width)
                        .into_iter()
                        .map(|line| Line::from(Span::styled(line, Style::default().fg(Color::Yellow)))),
                );
            }

            let item = ListItem::new(lines);

            if is_selected && focused { item.style(Style::default().bg(Color::DarkGray)) } else { item }
        })
        .collect::<Vec<_>>();
    let mut topology_state = ListState::default().with_selected(selected_topology_row);
    frame.render_stateful_widget(List::new(topology), topology_inner, &mut topology_state);

    let net_block =
        Block::default().borders(Borders::ALL).border_style(Style::default().fg(border)).title(" Group addresses ");
    let net_inner = net_block.inner(sections[1]);
    frame.render_widget(net_block, sections[1]);

    let selected_net_row =
        navigation.nets.iter().position(|row| selected == Some(&ProjectNavigationTarget::Net(row.id.clone())));

    let editing_net = match &app.navigation().edit_mode {
        EditMode::NetNameInput { net, buffer, cursor } => Some((net, buffer, *cursor)),
        _ => None,
    };

    let nets = navigation
        .nets
        .iter()
        .map(|row| {
            let is_selected = selected == Some(&ProjectNavigationTarget::Net(row.id.clone()));

            let style = if is_selected && focused {
                Style::default().bg(Color::DarkGray).fg(Color::White)
            } else {
                Style::default().fg(Color::White)
            };

            let label = if let Some((_, buffer, cursor)) = editing_net.filter(|(net, _, _)| *net == &row.id) {
                let mut value = buffer.clone();
                value.insert(cursor, '▏');
                format!("Name: {value}")
            } else {
                row.label.clone()
            };

            ListItem::new(Line::from(Span::styled(label, style)))
        })
        .collect::<Vec<_>>();

    if nets.is_empty() {
        frame
            .render_widget(Paragraph::new("No group addresses").style(Style::default().fg(Color::DarkGray)), net_inner);
    } else {
        let mut net_state = ListState::default().with_selected(selected_net_row);
        frame.render_stateful_widget(List::new(nets), net_inner, &mut net_state);
    }
}

/// `text` broken at spaces into lines no wider than `width` columns, each
/// starting with `indent`. A word longer than a line is broken inside.
fn wrap_indented(text: &str, indent: &str, width: usize) -> Vec<String> {
    let room = width.saturating_sub(indent.chars().count()).max(8);
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();

    for word in text.split_whitespace() {
        let mut word = word.to_owned();

        loop {
            let used = current.chars().count();

            let needed = word.chars().count() + usize::from(used > 0);
            if used + needed <= room {
                if used > 0 {
                    current.push(' ');
                }

                current.push_str(&word);

                break;
            }

            if used > 0 {
                lines.push(std::mem::take(&mut current));

                continue;
            }

            // Alone and still too long: break the word.
            let head: String = word.chars().take(room).collect();

            word = word.chars().skip(room).collect();
            lines.push(head);

            if word.is_empty() {
                break;
            }
        }
    }

    if !current.is_empty() {
        lines.push(current);
    }

    lines.into_iter().map(|line| format!("{indent}{line}")).collect()
}

#[cfg(test)]
fn programming_status_line(depth: usize, status: Option<DeviceProgrammingStatus>) -> Line<'static> {
    programming_status_line_with_requirements(depth, status, false)
}

fn programming_status_line_with_requirements(
    depth: usize,
    status: Option<DeviceProgrammingStatus>,
    pending: bool,
) -> Line<'static> {
    let mut spans = vec![Span::raw("  ".repeat(depth))];
    let image_status = if pending { None } else { status };
    for (index, (label, programmed)) in [
        ("Adr", status.map(|status| status.individual_address)),
        ("Prg", image_status.map(|status| status.application_program)),
        ("Par", image_status.map(|status| status.parameters)),
        ("Grp", image_status.map(|status| status.group_communication)),
        ("Cfg", image_status.map(|status| status.medium_configuration)),
    ]
    .into_iter()
    .enumerate()
    {
        if index > 0 {
            spans.push(Span::raw("  "));
        }

        let (text, style) = match programmed {
            Some(true) => (label.to_owned(), Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            Some(false) => (label.to_owned(), Style::default().fg(Color::Gray).add_modifier(Modifier::DIM)),
            None => (format!("{label}?"), Style::default().fg(Color::Yellow).add_modifier(Modifier::DIM)),
        };
        spans.push(Span::styled(text, style));
    }

    Line::from(spans)
}

fn render_project_overview(frame: &mut Frame, app: &App) {
    let area = centered_rect(92, 88, frame.area());
    frame.render_widget(Clear, area);

    let lines = app
        .project_overview()
        .expect("overview presence checked")
        .lines()
        .into_iter()
        .map(Line::from)
        .collect::<Vec<_>>();
    let paragraph = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" Project / nets / masked keys / state  [o/Esc close] "))
        .wrap(Wrap { trim: false });
    frame.render_widget(paragraph, area);
}

fn render_key_editor(frame: &mut Frame, app: &App) {
    let area = centered_rect(84, 72, frame.area());
    frame.render_widget(Clear, area);

    let editor = app.key_editor().expect("key-editor presence checked");
    let mut lines = editor
        .entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let marker = if index == editor.selected { ">" } else { " " };

            Line::from(format!("{marker} {:<42} {}", entry.label, entry.status))
        })
        .collect::<Vec<_>>();
    lines.push(Line::from(""));

    if let Some(input) = &editor.input {
        lines.push(Line::from(format!("Key: {}", "*".repeat(input.chars().count()))));
        lines.push(Line::from("Enter saves atomically; Esc clears this input"));
    } else {
        lines.push(Line::from("Enter edits; K/Esc closes. Existing identities cannot be overwritten."));
    }

    let paragraph = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" Project keys (masked) "))
        .wrap(Wrap { trim: false });
    frame.render_widget(paragraph, area);
}

/// Render the read-only package index and the form that turns one exact leaf
/// into a project-device request. Package files are never opened or modified
/// from this layer.
fn render_project_catalog<S: Clone>(frame: &mut Frame, dialog: &mut ProjectCatalogDialog<S>) {
    let area = catalog_popup_area(frame.area());
    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(Style::default().bg(Color::Black)), area);

    if matches!(dialog.mode(), CatalogDialogMode::Browse) {
        render_project_catalog_browser(frame, area, dialog);
    } else {
        render_catalog_add_form(frame, area, dialog);
    }
}

fn render_project_catalog_browser<S: Clone>(frame: &mut Frame, area: Rect, dialog: &mut ProjectCatalogDialog<S>) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .title(" Add project device — imported package catalog ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let footer_height = if dialog.notice().is_some() { 3 } else { 1 };

    let vertical = Layout::vertical([Constraint::Min(1), Constraint::Length(footer_height)]).split(inner);

    let body = if vertical[0].width >= 72 {
        Layout::horizontal([Constraint::Percentage(53), Constraint::Percentage(47)]).split(vertical[0])
    } else {
        Layout::vertical([Constraint::Percentage(52), Constraint::Percentage(48)]).split(vertical[0])
    };

    let list_block = Block::default().borders(Borders::ALL).title(" Catalog ");
    let list_inner = list_block.inner(body[0]);
    frame.render_widget(list_block, body[0]);

    let visible = usize::from(list_inner.height.max(1));
    let offset = dialog.scroll_offset_for(visible);
    let items = dialog
        .rows()
        .iter()
        .skip(offset)
        .take(visible)
        .map(|row| {
            let prefix = if row.has_children { if row.expanded { "▼ " } else { "▶ " } } else { "  " };
            let style = if !row.has_children && !row.instantiable {
                Style::default().fg(Color::DarkGray).add_modifier(Modifier::DIM)
            } else if row.has_children {
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };

            ListItem::new(Line::from(Span::styled(format!("{}{}{}", "  ".repeat(row.depth), prefix, row.label), style)))
        })
        .collect::<Vec<_>>();

    if items.is_empty() {
        frame.render_widget(
            Paragraph::new("No instantiable Catalog.xml entries are present in the imported packages")
                .style(Style::default().fg(Color::DarkGray))
                .wrap(Wrap { trim: false }),
            list_inner,
        );
    } else {
        let selected = dialog.selected().checked_sub(offset).filter(|selected| *selected < items.len());
        let mut state = ListState::default().with_selected(selected);
        let list = List::new(items)
            .highlight_style(Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD));
        frame.render_stateful_widget(list, list_inner, &mut state);
    }

    let details_block = Block::default().borders(Borders::ALL).title(" Exact package relation ");
    let details_inner = details_block.inner(body[1]);
    frame.render_widget(details_block, body[1]);

    let details = dialog.selected_leaf().map_or_else(
        || {
            vec![Line::from(Span::styled(
                "Select a product leaf to inspect its exact relation",
                Style::default().fg(Color::DarkGray),
            ))]
        },
        catalog_leaf_detail_lines,
    );
    frame.render_widget(Paragraph::new(details).wrap(Wrap { trim: false }), details_inner);

    let footer = if let Some(notice) = dialog.notice() {
        vec![
            Line::from(Span::styled(notice, Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))),
            Line::from(Span::styled(
                "↑/↓ Navigate  ←/→ Collapse/expand  Enter Select  Esc Close",
                Style::default().fg(Color::Cyan),
            )),
        ]
    } else {
        vec![Line::from(Span::styled(
            "↑/↓ Navigate  ←/→ Collapse/expand  Enter Select  Esc Close",
            Style::default().fg(Color::Cyan),
        ))]
    };

    frame.render_widget(Paragraph::new(footer).wrap(Wrap { trim: false }), vertical[1]);
}

fn catalog_leaf_detail_lines<S>(leaf: &crate::catalog_view::CatalogLeafView<S>) -> Vec<Line<'static>> {
    let order = leaf.order_number.as_deref().unwrap_or("—");
    let ap1 = leaf.application_program_ids.first().map_or("—", String::as_str);
    let ap2 = if leaf.application_program_ids.is_empty() {
        "—"
    } else {
        leaf.application_program_ids.get(1).map_or("absent", String::as_str)
    };
    let secure = match leaf.supports_data_secure {
        Some(true) => "supported",
        Some(false) => "not supported",
        None => "—",
    };
    let mask = leaf.mask_version.as_deref().unwrap_or("—");
    vec![
        detail_line("Name", &leaf.name),
        detail_line("Order number", order),
        detail_line("Mask", mask),
        detail_line("Medium", &leaf.medium_types),
        detail_line("Data Secure", secure),
        Line::default(),
        detail_line("CatalogItem", &leaf.catalog_item_id),
        detail_line("Product", &leaf.product_id),
        detail_line("Hardware", &leaf.hardware_id),
        detail_line("Hardware2Program", &leaf.hardware2program_id),
        detail_line("AP1", ap1),
        detail_line("AP2", ap2),
        detail_line("Package", &leaf.package_digest),
        detail_line("Relation fingerprint", &leaf.chain_digest),
        Line::default(),
        detail_line("Product registration", &leaf.product_registration.label()),
        detail_line("Program registration", &leaf.h2p_registration.label()),
        detail_line("Effective registration", &leaf.effective_registration.label()),
    ]
}

fn detail_line(label: &'static str, value: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{label}: "), Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw(value.to_owned()),
    ])
}

fn render_catalog_add_form<S: Clone>(frame: &mut Frame, area: Rect, dialog: &ProjectCatalogDialog<S>) {
    let CatalogDialogMode::Add(form) = dialog.mode() else { return };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .title(format!(" Add {} ", form.leaf.name));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let rows = Layout::vertical([
        Constraint::Length(5),
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Min(2),
        Constraint::Length(2),
    ])
    .split(inner);
    let summary = vec![
        detail_line("Order number", form.leaf.order_number.as_deref().unwrap_or("—")),
        detail_line(
            "Mask / medium",
            &format!("{} / {}", form.leaf.mask_version.as_deref().unwrap_or("—"), form.leaf.medium_types),
        ),
        detail_line("CatalogItem", &form.leaf.catalog_item_id),
        detail_line("Package", &form.leaf.package_digest),
    ];
    frame.render_widget(Paragraph::new(summary).wrap(Wrap { trim: false }), rows[0]);

    render_catalog_input(
        frame,
        rows[1],
        " Device ID ",
        &form.device_id,
        form.device_id_cursor,
        form.active_field == CatalogAddField::DeviceId,
    );
    render_catalog_input(
        frame,
        rows[2],
        " Individual address ",
        &form.address,
        form.address_cursor,
        form.active_field == CatalogAddField::IndividualAddress,
    );
    if let Some(error) = &form.error {
        frame.render_widget(
            Paragraph::new(error.as_str())
                .style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))
                .wrap(Wrap { trim: false }),
            rows[3],
        );
    } else {
        frame.render_widget(
            Paragraph::new("The address chooses an existing authored area and line. Package files remain untouched.")
                .style(Style::default().fg(Color::DarkGray))
                .wrap(Wrap { trim: false }),
            rows[3],
        );
    }
    frame.render_widget(
        Paragraph::new("Tab/Shift+Tab Field  ←/→ Cursor  Enter Add  Esc Back").style(Style::default().fg(Color::Cyan)),
        rows[4],
    );
}

fn render_catalog_input(frame: &mut Frame, area: Rect, title: &'static str, value: &str, cursor: usize, active: bool) {
    let border = if active { Color::Yellow } else { Color::DarkGray };
    let block = Block::default().borders(Borders::ALL).border_style(Style::default().fg(border)).title(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let shown = if active { value_with_cursor(value, cursor) } else { value.to_owned() };
    frame.render_widget(Paragraph::new(shown), inner);
}

fn value_with_cursor(value: &str, cursor: usize) -> String {
    let cursor = cursor.min(value.len());
    let mut shown = value.to_owned();
    if shown.is_char_boundary(cursor) {
        shown.insert(cursor, '▏');
    }
    shown
}

fn catalog_popup_area(area: Rect) -> Rect {
    let width = if area.width > 4 { area.width.saturating_sub(4).min(124) } else { area.width };
    let height = if area.height > 2 { area.height.saturating_sub(2).min(38) } else { area.height };
    Rect {
        x: area.x + area.width.saturating_sub(width) / 2,
        y: area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    }
}

/// The networks the interface search goes out on, each to choose.
fn render_network_dialog(frame: &mut Frame, dialog: &crate::search_networks::NetworkDialog) {
    let rows = u16::try_from(dialog.rows.len()).unwrap_or(u16::MAX).clamp(1, 20);
    let area = fixed_centered_rect(64, rows + 5, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .title(" Networks to search ")
        .style(Style::default().bg(Color::Black));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines: Vec<Line> = dialog
        .rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let mark = if row.chosen { "[x]" } else { "[ ]" };
            let state = match row.address {
                Some(address) if row.up => address.to_string(),
                Some(address) => format!("{address}  (down)"),
                None => "(not present)".to_owned(),
            };

            let style = if index == dialog.selected {
                Style::default().fg(Color::Black).bg(Color::Yellow)
            } else {
                Style::default().fg(Color::White)
            };

            Line::from(Span::styled(format!("{mark} {:<16} {state}", row.name), style))
        })
        .collect();
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "↑/↓: Select | Space: Choose | Enter: Save and search | Esc: Cancel",
        Style::default().fg(Color::DarkGray),
    )));
    frame.render_widget(Paragraph::new(lines), inner);
}

/// The key help: every key by where it acts, scrolled to `scroll`.
fn render_help(frame: &mut Frame, scroll: u16) {
    let area = centered_rect(80, 86, frame.area());
    frame.render_widget(Clear, area);

    let lines: Vec<Line> = crate::help::help_lines()
        .into_iter()
        .map(|(title, line)| {
            let style = if title {
                Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };

            Line::from(Span::styled(line, style))
        })
        .collect();
    let paragraph = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow))
                .title(" Keys  [↑/↓ PgUp/PgDn: scroll | ?/Esc: close] ")
                .style(Style::default().bg(Color::Black)),
        )
        .scroll((scroll, 0));
    frame.render_widget(paragraph, area);
}

/// The status messages shown so far, newest first, each wrapped to the
/// popup's width, with a blank line between them.
fn render_messages(frame: &mut Frame, app: &App, scroll: u16) {
    let area = centered_rect(80, 86, frame.area());
    frame.render_widget(Clear, area);

    // Wrapped here rather than by the paragraph, so the number of lines,
    // and with it the furthest useful scroll, is known.
    let width = usize::from(area.width.saturating_sub(2)).max(1);
    let mut lines: Vec<Line> = Vec::new();
    for (index, message) in app.status_history().enumerate() {
        if index > 0 {
            lines.push(Line::from(""));
        }
        let style = if index == 0 { Style::default().fg(Color::Yellow) } else { Style::default().fg(Color::White) };
        lines.extend(wrap_result_text(message, width).into_iter().map(|line| Line::from(Span::styled(line, style))));
    }
    if lines.is_empty() {
        lines.push(Line::from(Span::styled("No status message yet", Style::default().fg(Color::DarkGray))));
    }

    let last = u16::try_from(lines.len().saturating_sub(1)).unwrap_or(u16::MAX);
    let paragraph = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow))
                .title(" Status messages, newest first  [↑/↓ PgUp/PgDn: scroll | M/Esc: close] ")
                .style(Style::default().bg(Color::Black)),
        )
        .scroll((scroll.min(last), 0));
    frame.render_widget(paragraph, area);
}

/// A topology form: one row per shown field, the focused one highlighted,
/// choices between arrows, the error or the keys below.
fn render_topology_form(frame: &mut Frame, form: &crate::topology_form::TopologyForm) {
    let rows = form.rows();
    let label_width = rows.iter().map(|(label, _, _)| label.chars().count()).max().unwrap_or(0);
    let height = u16::try_from(rows.len()).unwrap_or(u16::MAX).saturating_add(6);
    let area = fixed_centered_rect(72, height, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .title(format!(" {} ", form.title))
        .style(Style::default().bg(Color::Black));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines: Vec<Line> = rows
        .iter()
        .map(|(label, value, focused)| {
            let value = if *focused && !value.starts_with('◂') { format!("{value}▏") } else { value.clone() };
            let style = if *focused {
                Style::default().fg(Color::Black).bg(Color::Yellow)
            } else {
                Style::default().fg(Color::White)
            };

            Line::from(vec![
                Span::styled(format!("{label:>label_width$}  "), Style::default().fg(Color::Gray)),
                Span::styled(value, style),
            ])
        })
        .collect();
    lines.push(Line::from(""));
    lines.push(match &form.error {
        Some(error) => {
            Line::from(Span::styled(error.clone(), Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)))
        }
        None => Line::from(Span::styled(
            "Tab/↑/↓: Field | ←/→: Choose | Enter: Apply | Esc: Cancel",
            Style::default().fg(Color::DarkGray),
        )),
    });
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

/// The question before a topology deletion, answered with `y` only.
fn render_topology_deletion(frame: &mut Frame, deletion: &crate::app::TopologyDeletion) {
    let area = fixed_centered_rect(72, 8, frame.area());
    frame.render_widget(Clear, area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))
        .title(" ⚠ Delete ")
        .style(Style::default().bg(Color::Black));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines = vec![
        Line::from(Span::styled(deletion.question.clone(), Style::default().fg(Color::White))),
        Line::from(""),
        Line::from(Span::styled("y: Delete | n/Esc: Keep", Style::default().fg(Color::Gray))),
    ];
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn centered_rect(width_percent: u16, height_percent: u16, area: Rect) -> Rect {
    let vertical = Layout::vertical([
        Constraint::Percentage((100 - height_percent) / 2),
        Constraint::Percentage(height_percent),
        Constraint::Percentage((100 - height_percent) / 2),
    ])
    .split(area);
    Layout::horizontal([
        Constraint::Percentage((100 - width_percent) / 2),
        Constraint::Percentage(width_percent),
        Constraint::Percentage((100 - width_percent) / 2),
    ])
    .split(vertical[1])[1]
}

fn fixed_centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);

    Rect {
        x: area.x + area.width.saturating_sub(width) / 2,
        y: area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    }
}

fn render_tabs(frame: &mut Frame, area: Rect, app: &App) {
    let focused = app.navigation().focus == Focus::Tabs;

    let tabs = [
        ("Parameters", MainTab::Parameters),
        ("Communication Objects", MainTab::CommObjects),
        ("Memory", MainTab::Memory),
        ("Procedure", MainTab::Procedure),
    ];

    let mut spans = Vec::new();
    spans.push(Span::raw(" "));

    for (i, (name, tab)) in tabs.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(" │ ", Style::default().fg(Color::DarkGray)));
        }

        let is_selected = *tab == app.navigation().current_tab;
        let style = if is_selected {
            if focused {
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White).add_modifier(Modifier::BOLD)
            }
        } else {
            Style::default().fg(Color::DarkGray)
        };

        if is_selected && focused {
            spans.push(Span::styled("[", Style::default().fg(Color::Yellow)));
            spans.push(Span::styled(*name, style));
            spans.push(Span::styled("]", Style::default().fg(Color::Yellow)));
        } else {
            spans.push(Span::styled(format!(" {} ", name), style));
        }
    }

    // Build title with program name and mask version info
    let title =
        format!(" KNX Viewer - {} │ {} ", app.product_view().product_name(), app.product_view().mask_version_display());

    let block =
        Block::default().borders(Borders::BOTTOM).border_style(Style::default().fg(Color::DarkGray)).title(title);

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let tabs_line = Paragraph::new(Line::from(spans));
    frame.render_widget(tabs_line, inner);
}

fn render_parameters_view(frame: &mut Frame, area: Rect, app: &mut App) {
    let sidebar_width = responsive_left_width(app.pane_layout().parameter_sidebar_width, area.width, 18, 30);
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(sidebar_width), Constraint::Min(1)])
        .split(area);

    render_sidebar(frame, chunks[0], &*app);
    render_param_content(frame, chunks[1], app);
}

fn render_sidebar(frame: &mut Frame, area: Rect, app: &App) {
    let focused = app.navigation().focus == Focus::Sidebar;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(if focused { Style::default().fg(Color::Yellow) } else { Style::default().fg(Color::DarkGray) })
        .title(" Pages ");

    let inner = block.inner(area);
    frame.render_widget(block, area);

    if app.form().tree_nodes.is_empty() {
        let empty = Paragraph::new("No pages").style(Style::default().fg(Color::DarkGray));
        frame.render_widget(empty, inner);
        return;
    }

    let items: Vec<ListItem> = app
        .form()
        .tree_nodes
        .iter()
        .enumerate()
        .map(|(i, node)| {
            let is_selected = i == app.navigation().selected_tree_idx && focused;

            // Build the indentation
            let indent = "  ".repeat(node.depth);

            // Expand/collapse indicator
            let prefix = if node.has_children { if node.expanded { "▼ " } else { "► " } } else { "  " };

            let style = if is_selected {
                Style::default().bg(Color::DarkGray).fg(Color::White)
            } else if node.is_group() {
                // Main groups are headers, not pages — ETS-style.
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
            } else if node.depth == 0 {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default().fg(Color::White)
            };

            // Truncate name if needed
            let max_len = inner.width.saturating_sub(4 + (node.depth * 2) as u16) as usize;
            let name = if node.name.len() > max_len {
                format!("{}...", &node.name[..max_len.saturating_sub(3)])
            } else {
                node.name.clone()
            };

            ListItem::new(Line::from(vec![
                Span::raw(indent),
                Span::styled(prefix, Style::default().fg(Color::Cyan)),
                Span::styled(name, style),
            ]))
        })
        .collect();

    let mut state = ListState::default().with_selected(Some(app.navigation().selected_tree_idx));
    frame.render_stateful_widget(List::new(items), inner, &mut state);
}

fn render_param_content(frame: &mut Frame, area: Rect, app: &mut App) {
    let focused = app.navigation().focus == Focus::Content && app.navigation().current_tab == MainTab::Parameters;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(if focused { Style::default().fg(Color::Yellow) } else { Style::default().fg(Color::DarkGray) })
        .title(format!(" {} ", app.current_node_name()));

    let inner = block.inner(area);
    frame.render_widget(block, area);

    if app.form().content_items.is_empty() {
        let empty = Paragraph::new("No parameters").style(Style::default().fg(Color::DarkGray));
        frame.render_widget(empty, inner);

        return;
    }

    // Render manually because pictures, separators, and authored multi-line
    // parameter labels may occupy more than one terminal row.
    let label_width =
        parameter_label_width(app.form().content_label_width, app.form().content_value_width, inner.width as usize);
    let content = app.form().content_items.clone();
    let has_other_content = content.len() > 1;
    let item_heights = content
        .iter()
        .map(|item| match item {
            ContentItem::Picture { ref_id, .. } => picture_item_height(
                app,
                ref_id,
                inner.width.saturating_sub(label_width as u16),
                inner.height,
                has_other_content,
            ) as usize,
            ContentItem::Table(table) => table_item_height(table, inner.height) as usize,
            _ => create_content_lines(item, false, app, inner.width as usize, label_width).len().max(1),
        })
        .collect::<Vec<_>>();
    let content_scroll_offset = app.content_scroll_offset_for_layout(&item_heights, usize::from(inner.height));

    // First pass: collect what we need to render to avoid borrow issues.
    // Every item occupies at least one row, so `inner.height` items are
    // enough to fill the viewport — without the bound this builds lines
    // for everything below the scroll offset on every frame, which large
    // pages cannot afford.
    let items_to_render: Vec<_> = app
        .form()
        .content_items
        .iter()
        .enumerate()
        .skip(content_scroll_offset)
        .take(inner.height as usize)
        .map(|(i, item)| {
            let is_selected = i == app.navigation().selected_content_idx && focused;

            match item {
                ContentItem::Picture { ref_id, text, alignment } => {
                    (i, is_selected, Some((ref_id.clone(), text.clone(), alignment.clone())), None, None)
                }
                ContentItem::Table(table) => (i, is_selected, None, Some(table.clone()), None),
                _ => {
                    let lines = create_content_lines(item, is_selected, app, inner.width as usize, label_width);
                    (i, is_selected, None, None, Some(lines))
                }
            }
        })
        .collect();

    // Second pass: render. Items may span several rows (pictures, wrapped
    // separator paragraphs).
    let mut y_offset = 0u16;

    for (_i, is_selected, picture_ref, table, lines) in items_to_render {
        if y_offset >= inner.height {
            break;
        }

        if let Some((ref_id, text, alignment)) = picture_ref {
            // Give the picture its natural height in cells (plus the
            // 1-row padding top and bottom) when the image size is
            // known; the legacy 5 rows otherwise.
            let desired_rows = picture_item_height(
                app,
                &ref_id,
                inner.width.saturating_sub(label_width as u16),
                inner.height,
                has_other_content,
            );

            let item_area = Rect {
                x: inner.x,
                y: inner.y + y_offset,
                width: inner.width,
                height: (inner.height - y_offset).min(desired_rows),
            };

            render_picture_item(
                frame,
                item_area,
                app,
                &ref_id,
                text.as_deref(),
                alignment.as_deref(),
                is_selected,
                label_width,
            );
            y_offset += item_area.height;
        } else if let Some(table) = table {
            let desired_rows = table_item_height(&table, inner.height);
            let item_area = Rect {
                x: inner.x,
                y: inner.y + y_offset,
                width: inner.width,
                height: (inner.height - y_offset).min(desired_rows),
            };
            render_parameter_table(frame, item_area, app, &table, is_selected);
            y_offset += item_area.height;
        } else if let Some(lines) = lines {
            for line in lines {
                if y_offset >= inner.height {
                    break;
                }

                let item_area = Rect { x: inner.x, y: inner.y + y_offset, width: inner.width, height: 1 };
                frame.render_widget(Paragraph::new(line), item_area);
                y_offset += 1;
            }
        }
    }
}

fn table_item_height(table: &ParameterTable, viewport_rows: u16) -> u16 {
    u16::try_from(table.rows.len().saturating_add(1)).unwrap_or(u16::MAX).min(viewport_rows).max(1)
}

fn picture_item_height(
    app: &mut App,
    ref_id: &str,
    value_width: u16,
    viewport_rows: u16,
    has_other_content: bool,
) -> u16 {
    #[cfg(feature = "images")]
    let natural = app.picture_cell_size(ref_id, value_width).map(|(_, rows)| rows.saturating_add(2)).unwrap_or(5);
    #[cfg(not(feature = "images"))]
    let natural = {
        let _ = (app, ref_id, value_width);
        5
    };

    bounded_picture_height(natural, viewport_rows, has_other_content)
}

/// Product pictures are explanatory aids, not full-screen pages. Preserve
/// their aspect ratio in the renderer but cap their terminal-row allocation
/// so subsequent controls remain reachable and visible.
fn bounded_picture_height(natural: u16, viewport_rows: u16, has_other_content: bool) -> u16 {
    let viewport_rows = viewport_rows.max(1);
    let maximum = if has_other_content {
        viewport_rows.saturating_div(2).clamp(3, 12).min(viewport_rows)
    } else {
        viewport_rows.min(12)
    };
    natural.max(1).min(maximum.max(1))
}

/// Create the display lines for a content item (used for manual rendering).
/// Most items are a single line; authored labels and separator paragraphs may
/// occupy several.
fn create_content_lines<'a>(
    item: &ContentItem,
    is_selected: bool,
    app: &App,
    width: usize,
    label_width: usize,
) -> Vec<Line<'a>> {
    let bg = if is_selected { Color::DarkGray } else { Color::Reset };

    match item {
        ContentItem::Parameter { text, suffix, widget, param_id, is_non_default } => {
            let highlight_non_default = *is_non_default && app.highlight_non_default_parameters();
            let bg = match (highlight_non_default, is_selected) {
                (true, true) => SELECTED_NON_DEFAULT_BACKGROUND,
                (true, false) => NON_DEFAULT_BACKGROUND,
                (false, _) => bg,
            };

            // Check if we're editing this parameter
            let editing = match &app.navigation().edit_mode {
                EditMode::NumberInput { param_id: edit_id, .. } => edit_id == param_id,
                EditMode::TextInput { param_id: edit_id, .. } => edit_id == param_id,
                EditMode::FloatInput { param_id: edit_id, .. } => edit_id == param_id,
                EditMode::EnumDropdown { param_id: edit_id, .. } => edit_id == param_id,
                EditMode::GroupAddressInput { .. }
                | EditMode::ObjectFlagsInput { .. }
                | EditMode::NetNameInput { .. }
                | EditMode::LanguageSelect { .. }
                | EditMode::None => false,
            };

            let cursor = if is_selected { "▸ " } else { "  " };
            let suffix_text = suffix.as_deref().unwrap_or("");
            let mut value_spans =
                Some(render_widget(widget, editing, app, suffix_text, width.saturating_sub(label_width)));

            let label_style = if highlight_non_default {
                Style::default().fg(Color::Black).bg(bg).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White).bg(bg)
            };

            parameter_label_lines(text, cursor, label_width)
                .into_iter()
                .map(|label| {
                    let mut spans = vec![Span::styled(label, label_style)];
                    if let Some(value_spans) = value_spans.take() {
                        spans.extend(value_spans.into_iter().map(|span| {
                            if highlight_non_default {
                                Span::styled(span.content, span.style.fg(Color::Black).bg(bg))
                            } else if bg != Color::Reset {
                                Span::styled(span.content, span.style.bg(bg))
                            } else {
                                span
                            }
                        }));
                    }

                    Line::from(spans).style(Style::default().bg(bg))
                })
                .collect()
        }
        ContentItem::Separator { text, ui_hint } => separator_lines(text.as_deref(), ui_hint.as_deref(), width, bg),
        ContentItem::Picture { .. } => {
            // Pictures are handled separately by render_picture_item
            vec![Line::from(vec![])]
        }
        ContentItem::Table(_) => {
            // Tables are handled separately by render_parameter_table.
            vec![Line::from(vec![])]
        }
    }
}

/// Render an ETS table without flattening away the row/column semantics that
/// give otherwise unlabeled parameters their meaning.
fn render_parameter_table(frame: &mut Frame, area: Rect, app: &App, table: &ParameterTable, selected: bool) {
    if area.height == 0 || area.width == 0 {
        return;
    }

    let selected_cell = selected.then(|| app.navigation().selected_table_cell).flatten();
    let visible_rows = usize::from(area.height.saturating_sub(1)).max(1);
    let first_row = selected_cell.map(|(row, _)| row.saturating_sub(visible_rows.saturating_sub(1))).unwrap_or(0);

    let header_style = Style::default().fg(Color::White).add_modifier(Modifier::BOLD);
    let mut headers = Vec::with_capacity(table.columns.len() + 1);
    headers.push(Cell::from(table.corner_label.clone()).style(header_style));
    headers.extend(table.columns.iter().map(|column| Cell::from(column.text.clone()).style(header_style)));

    let rows = table.rows.iter().enumerate().skip(first_row).take(visible_rows).map(|(row_index, row)| {
        let mut cells = Vec::with_capacity(row.cells.len() + 1);
        cells.push(Cell::from(row.text.clone()).style(Style::default().fg(Color::Gray)));
        for (column_index, cell) in row.cells.iter().enumerate() {
            let active = selected_cell == Some((row_index, column_index));
            let Some(cell) = cell else {
                cells.push(Cell::from(""));
                continue;
            };
            match cell {
                crate::app::ParameterTableCell::Text(text) => {
                    cells.push(Cell::from(text.clone()).style(Style::default().fg(Color::DarkGray)));
                }
                crate::app::ParameterTableCell::Parameter { param_id, suffix, widget, is_non_default } => {
                    let editing = match &app.navigation().edit_mode {
                        EditMode::NumberInput { param_id: edited, .. }
                        | EditMode::TextInput { param_id: edited, .. }
                        | EditMode::FloatInput { param_id: edited, .. }
                        | EditMode::EnumDropdown { param_id: edited, .. } => edited == param_id,
                        _ => false,
                    };
                    let available =
                        usize::from(area.width).saturating_sub(4).checked_div(table.columns.len().max(1)).unwrap_or(1);
                    let mut spans = render_widget(widget, editing, app, suffix.as_deref().unwrap_or(""), available);
                    if active {
                        spans.insert(0, Span::raw("▸"));
                    }
                    let background = match (*is_non_default && app.highlight_non_default_parameters(), active) {
                        (true, true) => SELECTED_NON_DEFAULT_BACKGROUND,
                        (true, false) => NON_DEFAULT_BACKGROUND,
                        (false, true) => Color::DarkGray,
                        (false, false) => Color::Reset,
                    };
                    cells.push(Cell::from(Line::from(spans)).style(Style::default().bg(background)));
                }
            }
        }
        Row::new(cells)
    });

    let row_label_width = table
        .rows
        .iter()
        .map(|row| UnicodeWidthStr::width(row.text.as_str()))
        .chain(std::iter::once(UnicodeWidthStr::width(table.corner_label.as_str())))
        .max()
        .unwrap_or(1)
        .saturating_add(1);
    let mut widths = Vec::with_capacity(table.columns.len() + 1);
    widths.push(Constraint::Length(u16::try_from(row_label_width).unwrap_or(u16::MAX)));
    widths.extend(table.columns.iter().map(|column| Constraint::Fill(column.weight)));

    frame.render_widget(Table::new(rows, widths).header(Row::new(headers)).column_spacing(1), area);
}

/// Render a `ParameterSeparator` the way ETS distinguishes them: an explicit
/// `HorizontalRuler` is a divider, `Information` is a note, and a plain
/// separator is its text alone — heading or paragraph — or vertical
/// spacing when the text is empty. Only a `HorizontalRuler` draws dashes.
fn separator_lines<'a>(text: Option<&str>, ui_hint: Option<&str>, width: usize, bg: Color) -> Vec<Line<'a>> {
    let ruler_style = Style::default().fg(Color::DarkGray).bg(bg);
    // Vendor texts embed CRLF and LF line breaks (`&#xD;&#xA;` / `&#xA;`).
    let text = text.unwrap_or("").replace("\r\n", "\n");
    let trimmed = text.trim();

    match ui_hint {
        Some("HorizontalRuler") => vec![Line::from(Span::styled("─".repeat(width), ruler_style))],
        Some("Information") => {
            // Informational note: distinct color, ℹ marker on the first line.
            let style = Style::default().fg(Color::Cyan).bg(bg);
            wrapped_paragraph(trimmed, width.saturating_sub(2), style, "ℹ ", "  ")
        }
        _ => {
            if trimmed.is_empty() {
                // Plain empty separator: vertical spacing, not a ruler. The
                // full-width blank keeps the selection highlight visible.
                vec![Line::from(Span::styled(" ".repeat(width), ruler_style))]
            } else {
                // Text, kept as the author's line breaks, wrapped to width.
                // Leading whitespace stays: vendors indent separator text
                // with literal spaces ("    Slave 1") and ETS renders
                // them verbatim.
                let style = Style::default().fg(Color::Gray).bg(bg);
                wrapped_paragraph(text.trim_end(), width, style, "", "")
            }
        }
    }
}

/// Word-wrap `text` to `width` columns, preserving its own line breaks.
/// `first_prefix` starts the first line, `cont_prefix` every following one.
fn wrapped_paragraph<'a>(
    text: &str,
    width: usize,
    style: Style,
    first_prefix: &str,
    cont_prefix: &str,
) -> Vec<Line<'a>> {
    let width = width.max(8);
    let mut lines = Vec::new();
    let mut first = true;

    for source_line in text.lines() {
        // An empty source line is a paragraph break the author wrote.
        if source_line.trim().is_empty() {
            lines.push(String::new());
            continue;
        }

        // Each source line keeps its own leading whitespace — on wrapped
        // continuation rows too — since ETS renders it verbatim.
        let indent: String = source_line.chars().take_while(|c| c.is_whitespace()).collect();
        let wrap_width = width.saturating_sub(indent.chars().count()).max(8);

        let mut current = String::new();
        for word in source_line.split_whitespace() {
            let candidate_len = if current.is_empty() {
                word.chars().count()
            } else {
                current.chars().count() + 1 + word.chars().count()
            };
            if candidate_len > wrap_width && !current.is_empty() {
                lines.push(format!("{indent}{}", std::mem::take(&mut current)));
            }
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(word);
        }
        if !current.is_empty() {
            lines.push(format!("{indent}{current}"));
        }
    }

    lines
        .into_iter()
        .map(|l| {
            let prefix = if first { first_prefix } else { cont_prefix };
            first = false;
            Line::from(Span::styled(format!("{prefix}{l}"), style))
        })
        .collect()
}

/// Render a picture item with inline image in the value column.
#[allow(clippy::too_many_arguments)]
fn render_picture_item(
    frame: &mut Frame,
    area: Rect,
    app: &mut App,
    ref_id: &str,
    text: Option<&str>,
    alignment: Option<&str>,
    is_selected: bool,
    label_width: usize,
) {
    let bg = if is_selected { Color::DarkGray } else { Color::Reset };

    // Calculate value column area (skip the label column width)
    // Add 1 row padding top and bottom for breathing room
    let padding = if area.height > 2 { 1 } else { 0 };
    let value_area = Rect {
        x: area.x + (label_width as u16).min(area.width),
        y: area.y + padding,
        width: area.width.saturating_sub(label_width as u16),
        height: area.height.saturating_sub(padding * 2),
    };

    // The picture parameter's Text goes in the label column, the way a
    // parameter label sits left of its value widget in ETS, vertically
    // centered on the image as ETS does ("Anschluss-Schema:" sits at the
    // wiring diagram's mid-height). The text may carry its own line
    // breaks (the Weinzierl logo caption does).
    if let Some(text) = text {
        let label_height = area.height.saturating_sub(padding * 2);
        let label_cols = (label_width as u16).min(area.width);
        let max_len = label_cols as usize;
        let lines: Vec<Line> = text
            .replace("\r\n", "\n")
            .lines()
            .take(label_height as usize)
            .map(|line| {
                Line::from(Span::styled(truncate_string(line, max_len), Style::default().fg(Color::White).bg(bg)))
            })
            .collect();
        let v_offset = label_height.saturating_sub(lines.len() as u16) / 2;
        let label_area = Rect {
            x: area.x,
            y: area.y + padding + v_offset,
            width: label_cols,
            height: label_height.saturating_sub(v_offset),
        };
        frame.render_widget(Paragraph::new(lines), label_area);
    }

    // ETS places the picture inside the value column per the type's
    // HorizontalAlignment (Left is the schema default).
    let text_alignment = match alignment {
        Some("Right") => ratatui::layout::Alignment::Right,
        Some("Middle") => ratatui::layout::Alignment::Center,
        _ => ratatui::layout::Alignment::Left,
    };

    // Render image in the value column
    #[cfg(feature = "images")]
    {
        // Give the image an exactly-sized area at its logical-pixel cell
        // extent, placed per HorizontalAlignment. Resize::Scale below
        // fills it exactly, up- or downscaling as the terminal's device
        // pixel density demands.
        let image_area = match app.picture_cell_size(ref_id, value_area.width) {
            Some((cols, rows)) => {
                let (width, height) = fit_picture_cells(cols, rows, value_area.width, value_area.height);
                let x = match alignment {
                    Some("Right") => value_area.x + value_area.width - width,
                    Some("Middle") => value_area.x + (value_area.width - width) / 2,
                    _ => value_area.x,
                };
                Rect { x, y: value_area.y, width, height }
            }
            None => value_area,
        };

        if let Some(protocol) = app.load_image(ref_id) {
            let image: StatefulImage<StatefulProtocol> =
                StatefulImage::default().resize(Resize::Scale(Some(FilterType::Lanczos3)));
            frame.render_stateful_widget(image, image_area, protocol);
        } else {
            // Show placeholder if image not found
            let placeholder = Paragraph::new(format!("[{}]", ref_id))
                .alignment(text_alignment)
                .style(Style::default().fg(Color::DarkGray).bg(bg));
            frame.render_widget(placeholder, value_area);
        }
    }
    #[cfg(not(feature = "images"))]
    {
        // Without images feature, just show the ref_id as text
        let _ = app; // suppress unused warning
        let placeholder = Paragraph::new(format!("[Image: {}]", ref_id))
            .alignment(text_alignment)
            .style(Style::default().fg(Color::Yellow).bg(bg));
        frame.render_widget(placeholder, value_area);
    }
}

#[cfg(any(feature = "images", test))]
fn fit_picture_cells(cols: u16, rows: u16, max_cols: u16, max_rows: u16) -> (u16, u16) {
    let cols = cols.min(max_cols);

    let rows = rows.max(1);
    if rows <= max_rows {
        return (cols, rows);
    }

    if max_rows == 0 {
        return (0, 0);
    }

    let width = (u32::from(cols) * u32::from(max_rows)).div_ceil(u32::from(rows)).max(1);
    (u16::try_from(width).unwrap_or(max_cols).min(max_cols), max_rows)
}

fn render_widget<'a>(widget: &WidgetType, editing: bool, app: &App, suffix: &str, max_width: usize) -> Vec<Span<'a>> {
    match widget {
        WidgetType::Dropdown { options, current_idx } => {
            let value_text = options.get(*current_idx).map(|(_, text)| text.as_str()).unwrap_or("?");
            let display = truncate_string(value_text, max_width.saturating_sub(4));

            if editing {
                vec![
                    Span::styled("[", Style::default().fg(Color::Yellow)),
                    Span::styled(display, Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
                    Span::styled(" ▼]", Style::default().fg(Color::Yellow)),
                ]
            } else {
                vec![
                    Span::styled("[", Style::default().fg(Color::DarkGray)),
                    Span::styled(display, Style::default().fg(Color::Green)),
                    Span::styled(" ▼]", Style::default().fg(Color::DarkGray)),
                ]
            }
        }
        WidgetType::Number { value, min, max } => {
            let (value_str, selected) = match &app.navigation().edit_mode {
                EditMode::NumberInput { buffer, select_all, .. } if editing => {
                    let text = if *select_all { buffer.clone() } else { format!("{}▏", buffer) };
                    (text, *select_all)
                }
                _ => (value.to_string(), false),
            };

            let range_hint = match (min, max) {
                (Some(mn), Some(mx)) => format!(" ({}..{})", mn, mx),
                _ => String::new(),
            };

            if editing {
                let value_style = Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD);
                let value_style = if selected { value_style.add_modifier(Modifier::REVERSED) } else { value_style };

                vec![
                    Span::styled("[", Style::default().fg(Color::Yellow)),
                    Span::styled(value_str, value_style),
                    Span::styled("]", Style::default().fg(Color::Yellow)),
                    Span::styled(format!(" {}", suffix), Style::default().fg(Color::DarkGray)),
                    Span::styled(range_hint, Style::default().fg(Color::DarkGray)),
                ]
            } else {
                vec![
                    Span::styled("[", Style::default().fg(Color::DarkGray)),
                    Span::styled(value_str, Style::default().fg(Color::Cyan)),
                    Span::styled("]", Style::default().fg(Color::DarkGray)),
                    Span::styled(format!(" {}", suffix), Style::default().fg(Color::DarkGray)),
                ]
            }
        }
        WidgetType::Float { value, min, max } => {
            let value_str = match &app.navigation().edit_mode {
                EditMode::FloatInput { buffer, cursor, .. } if editing => {
                    let mut text = buffer.clone();
                    text.insert(*cursor, '▏');
                    text
                }
                _ => value.to_string(),
            };

            if editing {
                vec![
                    Span::styled("[", Style::default().fg(Color::Yellow)),
                    Span::styled(value_str, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                    Span::styled("]", Style::default().fg(Color::Yellow)),
                    Span::styled(format!(" {suffix}"), Style::default().fg(Color::DarkGray)),
                    Span::styled(format!(" ({min}..{max})"), Style::default().fg(Color::DarkGray)),
                ]
            } else {
                vec![
                    Span::styled("[", Style::default().fg(Color::DarkGray)),
                    Span::styled(value_str, Style::default().fg(Color::Cyan)),
                    Span::styled("]", Style::default().fg(Color::DarkGray)),
                    Span::styled(format!(" {suffix}"), Style::default().fg(Color::DarkGray)),
                ]
            }
        }
        WidgetType::Text { value } => {
            let value_str = match &app.navigation().edit_mode {
                EditMode::TextInput { buffer, cursor, .. } if editing => {
                    let mut s = buffer.clone();
                    s.insert(*cursor, '▏');
                    s
                }
                _ => value.clone(),
            };

            let display = truncate_string(&value_str, max_width.saturating_sub(2));

            if editing {
                vec![
                    Span::styled("[", Style::default().fg(Color::Yellow)),
                    Span::styled(display, Style::default().fg(Color::LightMagenta).add_modifier(Modifier::BOLD)),
                    Span::styled("]", Style::default().fg(Color::Yellow)),
                ]
            } else {
                vec![
                    Span::styled("[", Style::default().fg(Color::DarkGray)),
                    Span::styled(display, Style::default().fg(Color::LightMagenta)),
                    Span::styled("]", Style::default().fg(Color::DarkGray)),
                ]
            }
        }
        WidgetType::ReadOnly { value } => {
            vec![
                Span::styled(value.clone(), Style::default().fg(Color::DarkGray)),
                Span::styled(format!(" {}", suffix), Style::default().fg(Color::DarkGray)),
            ]
        }
    }
}

fn render_comm_objects_view(frame: &mut Frame, area: Rect, app: &mut App) {
    let focused = app.navigation().focus == Focus::Content && app.navigation().current_tab == MainTab::CommObjects;
    let visible_rows = usize::from(area.height.saturating_sub(4)).max(1);
    let comm_obj_scroll_offset = app.comm_object_scroll_offset_for(visible_rows);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(if focused { Style::default().fg(Color::Yellow) } else { Style::default().fg(Color::DarkGray) })
        .title(if comm_obj_scroll_offset > 0 || app.product_view().com_object_rows.as_slice().len() > 20 {
            format!(
                " Communication Objects ({}) [{}-{}] ",
                app.product_view().com_object_rows.as_slice().len(),
                comm_obj_scroll_offset + 1,
                (comm_obj_scroll_offset + 20).min(app.product_view().com_object_rows.as_slice().len())
            )
        } else {
            format!(" Communication Objects ({}) ", app.product_view().com_object_rows.as_slice().len())
        });

    let inner = block.inner(area);
    frame.render_widget(block, area);

    if app.product_view().com_object_rows.is_empty() {
        let empty = Paragraph::new("No communication objects").style(Style::default().fg(Color::DarkGray));
        frame.render_widget(empty, inner);
        return;
    }

    // Build table header
    let header = Row::new(vec![
        "No",
        "Name",
        "Function",
        "Group Addr",
        "Size",
        "DPT",
        "Prio",
        "C",
        "R",
        "W",
        "T",
        "U",
        "I",
        "Src",
    ])
    .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
    .bottom_margin(0);

    // Check if we're editing a group address
    let editing_object = match &app.navigation().edit_mode {
        EditMode::GroupAddressInput { object_number, buffer } => Some((*object_number, buffer.clone())),
        _ => None,
    };
    let editing_flags = match &app.navigation().edit_mode {
        EditMode::ObjectFlagsInput { object_number, buffer } => Some((*object_number, buffer.clone())),
        _ => None,
    };

    // Calculate visible height (area minus header, borders).
    let visible_rows = inner.height.saturating_sub(2) as usize;

    // Build table rows with scroll offset
    let rows: Vec<Row> = app
        .product_view()
        .com_object_rows
        .iter()
        .enumerate()
        .skip(comm_obj_scroll_offset)
        .take(visible_rows)
        .map(|(i, row)| {
            let is_selected = i == app.navigation().selected_obj_idx && focused;
            let is_editing = editing_object.as_ref().is_some_and(|(n, _)| *n == row.number);
            let style =
                if is_selected { Style::default().bg(Color::DarkGray).fg(Color::White) } else { Style::default() };

            let flag = |b: bool| if b { "●" } else { "○" };

            // Show input buffer if editing this row's group address
            let group_addr_display = if is_editing {
                let buffer = &editing_object.as_ref().unwrap().1;
                format!("▸{}█", buffer)
            } else if row.group_address.is_empty() {
                "—".to_string()
            } else {
                row.group_address.clone()
            };

            let name = editing_flags
                .as_ref()
                .filter(|(number, _)| *number == row.number)
                .map_or_else(|| truncate_string(&row.name, 35), |(_, buffer)| format!("FLAGS: {buffer}█"));
            Row::new(vec![
                format!("{:3}", row.number),
                name,
                truncate_string(&row.function, 25),
                group_addr_display,
                row.size.clone(),
                truncate_string(&row.dpt, 14),
                row.priority.clone(),
                flag(row.flag_c).to_string(),
                flag(row.flag_r).to_string(),
                flag(row.flag_w).to_string(),
                flag(row.flag_t).to_string(),
                flag(row.flag_u).to_string(),
                flag(row.flag_i).to_string(),
                row.provenance.clone(),
            ])
            .style(style)
        })
        .collect();

    let widths = [
        Constraint::Length(4),  // No
        Constraint::Length(37), // Name
        Constraint::Length(27), // Function
        Constraint::Length(12), // Group Addr
        Constraint::Length(10), // Size
        Constraint::Length(16), // DPT
        Constraint::Length(5),  // Prio
        Constraint::Length(2),  // C
        Constraint::Length(2),  // R
        Constraint::Length(2),  // W
        Constraint::Length(2),  // T
        Constraint::Length(2),  // U
        Constraint::Length(2),  // I
        Constraint::Length(8),  // source provenance
    ];

    let table = Table::new(rows, widths).header(header).row_highlight_style(Style::default().bg(Color::DarkGray));

    frame.render_widget(table, inner);
}

/// The offline-compiled download procedure: a step list beside the full
/// compiler representation of the selected step.
fn render_procedure_view(frame: &mut Frame, area: Rect, app: &mut App) {
    let focused = app.navigation().focus == Focus::Content && app.navigation().current_tab == MainTab::Procedure;
    let border = if focused { Style::default().fg(Color::Yellow) } else { Style::default().fg(Color::DarkGray) };
    let Some(view) = app.procedure_view() else {
        // The status worker compiles the procedure with the project's keys
        // and peers; a standalone product has neither.
        let text = if app.project_navigation().is_some() {
            "Compiling the download procedure with the programming status…"
        } else {
            "The download procedure needs a project device"
        };
        let paragraph = Paragraph::new(text)
            .style(Style::default().fg(Color::DarkGray))
            .block(Block::default().borders(Borders::ALL).border_style(border).title(" Download Procedure "));
        frame.render_widget(paragraph, area);
        return;
    };

    if let Some(message) = &view.message {
        let paragraph = Paragraph::new(message.clone())
            .style(Style::default().fg(Color::Red))
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).border_style(border).title(" Download Procedure "));
        frame.render_widget(paragraph, area);
        return;
    }

    let header_height = u16::try_from(view.header.len()).unwrap_or(u16::MAX).saturating_add(2);
    let rows_area = Layout::vertical([Constraint::Length(header_height), Constraint::Min(3)]).split(area);
    let header = Paragraph::new(view.header.iter().map(|line| Line::from(line.clone())).collect::<Vec<_>>()).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(" Download Procedure (offline compile; live preparation may narrow it) "),
    );
    frame.render_widget(header, rows_area[0]);

    let columns = Layout::horizontal([Constraint::Percentage(60), Constraint::Percentage(40)]).split(rows_area[1]);
    let total = view.rows.len();
    let visible_rows = usize::from(columns[0].height.saturating_sub(3)).max(1);
    let scroll = app.procedure_scroll_offset_for(visible_rows);
    let selected = app.navigation().selected_step_idx;
    let view = app.procedure_view().expect("the procedure view was present above");

    let list_block = Block::default().borders(Borders::ALL).border_style(border).title(format!(" Steps ({total}) "));
    let detail_block = Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::DarkGray));
    if view.rows.is_empty() {
        frame.render_widget(
            Paragraph::new("The download has no procedure steps")
                .style(Style::default().fg(Color::DarkGray))
                .block(list_block),
            columns[0],
        );
        frame.render_widget(detail_block.title(" Step "), columns[1]);
        return;
    }

    let header = Row::new(vec!["#", "Operation", "Sections", "Summary"])
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    let rows: Vec<Row> = view
        .rows
        .iter()
        .enumerate()
        .skip(scroll)
        .take(visible_rows)
        .map(|(index, row)| {
            let style = if index == selected && focused {
                Style::default().bg(Color::DarkGray).fg(Color::White)
            } else if index == selected {
                Style::default().add_modifier(Modifier::BOLD)
            } else if row.secure_only {
                Style::default().fg(Color::Magenta)
            } else {
                Style::default()
            };
            Row::new(vec![
                format!("{:4}", index + 1),
                row.operation.to_owned(),
                row.sections.clone(),
                row.summary.clone(),
            ])
            .style(style)
        })
        .collect();
    let widths = [Constraint::Length(5), Constraint::Length(12), Constraint::Length(12), Constraint::Min(10)];
    frame.render_widget(Table::new(rows, widths).header(header).block(list_block), columns[0]);

    // TODO: Scroll the detail pane; long steps such as absolute segments
    // with many transfers are clipped at the pane's bottom edge.
    let row = &view.rows[selected.min(view.rows.len() - 1)];
    let title = format!(" Step {}{} ", selected + 1, if row.secure_only { " (secure only)" } else { "" });
    frame.render_widget(
        Paragraph::new(procedure_detail_lines(&row.detail)).wrap(Wrap { trim: false }).block(detail_block.title(title)),
        columns[1],
    );
}

/// Align labels in one column; continuation lines of a multi-line value
/// (long payloads) stay under the value column.
fn procedure_detail_lines(fields: &[DetailField]) -> Vec<Line<'static>> {
    let width = fields.iter().map(|field| UnicodeWidthStr::width(field.label.as_str())).max().unwrap_or(0);
    let mut lines = Vec::new();
    for field in fields {
        for (index, value) in field.value.split('\n').enumerate() {
            let label = if index == 0 { field.label.as_str() } else { "" };
            let padding = width - UnicodeWidthStr::width(label);
            lines.push(Line::from(vec![
                Span::styled(format!("{label}{}  ", " ".repeat(padding)), Style::default().fg(Color::Cyan)),
                Span::raw(value.to_owned()),
            ]));
        }
    }
    lines
}

fn parameter_label_width(label_width: usize, value_width: usize, available_width: usize) -> usize {
    let minimum = (available_width / 2).min(16);
    let reserved_value_width = value_width.min(available_width.saturating_sub(minimum));
    let maximum = available_width.saturating_sub(reserved_value_width);

    label_width
        .saturating_add(PARAMETER_LABEL_PREFIX_WIDTH)
        .saturating_add(PARAMETER_COLUMN_GAP)
        .clamp(minimum, maximum)
}

fn parameter_label_lines(text: &str, cursor: &str, width: usize) -> Vec<String> {
    let cursor_width = UnicodeWidthStr::width(cursor);
    let text_width = width.saturating_sub(cursor_width).saturating_sub(PARAMETER_COLUMN_GAP);
    let continuation = " ".repeat(cursor_width);
    let column_gap = " ".repeat(PARAMETER_COLUMN_GAP);
    let text = text.replace("\r\n", "\n");

    text.split('\n')
        .enumerate()
        .map(|(index, line)| {
            let prefix = if index == 0 { cursor } else { &continuation };
            format!("{prefix}{}{column_gap}", padded_string(line, text_width))
        })
        .collect()
}

fn padded_string(value: &str, width: usize) -> String {
    let mut display = truncate_string(value, width);
    let padding = width.saturating_sub(UnicodeWidthStr::width(display.as_str()));
    display.push_str(&" ".repeat(padding));

    display
}

fn truncate_string(value: &str, max_width: usize) -> String {
    if UnicodeWidthStr::width(value) <= max_width {
        return value.to_string();
    }

    if max_width == 0 {
        return String::new();
    }

    let content_width = max_width - 1;
    let mut width = 0;
    let mut end = 0;

    for (offset, character) in value.char_indices() {
        let character_width = UnicodeWidthChar::width(character).unwrap_or(0);
        if width + character_width > content_width {
            break;
        }

        width += character_width;
        end = offset + character.len_utf8();
    }

    format!("{}…", &value[..end])
}

fn render_memory_view(frame: &mut Frame, area: Rect, app: &mut App) {
    let sidebar_width = responsive_left_width(app.pane_layout().memory_sidebar_width, area.width, 20, 30);
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(sidebar_width), Constraint::Min(1)])
        .split(area);

    render_segment_selector(frame, chunks[0], app);
    render_hex_view(frame, chunks[1], app);
}

/// Honor a preferred column width while reserving room for the pane on its
/// right. On a narrow terminal the preferred/minimum left width yields first;
/// because the preference itself is untouched, enlarging the window restores
/// the user's split instead of making the temporary compression permanent.
fn responsive_left_width(preferred: u16, total: u16, minimum_left: u16, minimum_right: u16) -> u16 {
    if total == 0 {
        return 0;
    }

    let maximum_left = total.saturating_sub(minimum_right).max(1);

    if maximum_left < minimum_left { maximum_left } else { preferred.clamp(minimum_left, maximum_left) }
}

fn render_segment_selector(frame: &mut Frame, area: Rect, app: &App) {
    let focused = app.navigation().focus == Focus::Sidebar && app.navigation().current_tab == MainTab::Memory;

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(if focused { Style::default().fg(Color::Yellow) } else { Style::default().fg(Color::DarkGray) })
        .title(format!(" Segments ({}) ", app.product_view().memory_segments.as_slice().len()));

    let inner = block.inner(area);
    frame.render_widget(block, area);

    if app.product_view().memory_segments.is_empty() {
        let text = app.product_view().memory_message.clone().unwrap_or_else(|| "No memory segments".to_owned());
        let empty = Paragraph::new(text).wrap(Wrap { trim: true }).style(Style::default().fg(Color::Yellow));
        frame.render_widget(empty, inner);

        return;
    }

    let items: Vec<ListItem> = app
        .product_view()
        .memory_segments
        .iter()
        .enumerate()
        .map(|(i, seg)| {
            let is_selected = i == app.navigation().selected_segment_idx && focused;

            // What a download would write of the segment, against the
            // image on record.
            let differing = if app.product_view().memory_recorded { seg.differing() } else { 0 };
            let change = if differing > 0 { format!(" Δ{differing}") } else { String::new() };

            let text = format!(
                "{} {}B{change} {}",
                seg.location_label(),
                seg.data.len(),
                seg.memory_type.as_deref().unwrap_or("")
            );

            let style = if is_selected {
                Style::default().bg(Color::DarkGray).fg(Color::White)
            } else {
                Style::default().fg(Color::White)
            };

            let max_len = inner.width.saturating_sub(2) as usize;
            let display = truncate_string(&text, max_len);

            ListItem::new(Line::from(Span::styled(display, style)))
        })
        .collect();

    let mut state = ListState::default().with_selected(Some(app.navigation().selected_segment_idx));
    frame.render_stateful_widget(List::new(items), inner, &mut state);
}

fn render_hex_view(frame: &mut Frame, area: Rect, app: &mut App) {
    let focused = app.navigation().focus == Focus::Content && app.navigation().current_tab == MainTab::Memory;
    let selected_segment_idx = app.navigation().selected_segment_idx;
    let recorded = app.product_view().memory_recorded;

    let title = if let Some(seg) = app.product_view().memory_segments.as_slice().get(selected_segment_idx) {
        let record = if recorded {
            format!("{} of {} bytes differ from the record", seg.differing(), seg.data.len())
        } else {
            "no image on record".to_owned()
        };

        format!(" {} @ {} | {record} ", seg.id, seg.location_label())
    } else {
        " No Segment ".to_string()
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(if focused { Style::default().fg(Color::Yellow) } else { Style::default().fg(Color::DarkGray) })
        .title(title);

    let inner = block.inner(area);
    frame.render_widget(block, area);

    // The viewport can change independently of keyboard navigation when the
    // terminal or a neighbouring pane is resized.
    let visible_lines = usize::from(inner.height.saturating_sub(2)).max(1);
    let memory_scroll_offset = app.memory_scroll_offset_for(visible_lines);

    let segment = match app.product_view().memory_segments.as_slice().get(selected_segment_idx) {
        Some(s) => s,
        None => {
            let text = app.product_view().memory_message.clone().unwrap_or_else(|| "No segment selected".to_owned());
            let empty = Paragraph::new(text).wrap(Wrap { trim: true }).style(Style::default().fg(Color::Yellow));
            frame.render_widget(empty, inner);

            return;
        }
    };

    if segment.data.is_empty() {
        let empty = Paragraph::new("(no data in segment)").style(Style::default().fg(Color::DarkGray));
        frame.render_widget(empty, inner);

        return;
    }

    // Calculate visible lines (reserve 2 lines: 1 for header, 1 for info)
    let total_lines = segment.data.len().div_ceil(16);

    // Build hex dump lines
    let mut lines: Vec<Line> = Vec::with_capacity(visible_lines + 2);

    // Header line
    lines.push(Line::from(vec![Span::styled(
        "Offset    00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F  ASCII",
        Style::default().fg(Color::Cyan),
    )]));

    // Data lines
    for line_idx in 0..visible_lines {
        let actual_line = memory_scroll_offset + line_idx;
        if actual_line >= total_lines {
            break;
        }

        let offset = actual_line * 16;

        let mut spans = Vec::new();

        // Offset column
        spans.push(Span::styled(format!("{:04X}:     ", offset), Style::default().fg(Color::DarkGray)));

        // Hex bytes
        for i in 0..16 {
            let byte_offset = offset + i;

            if byte_offset >= segment.data.len() {
                spans.push(Span::raw("   "));
            } else {
                let byte = segment.data[byte_offset];
                let is_selected = byte_offset == app.navigation().selected_byte_offset && focused;
                let is_annotated = app.get_annotation_at_offset(byte_offset).is_some();

                // A byte the record holds otherwise, or not at all, is
                // one a download writes; that outranks its annotation.
                let compared = if recorded { segment.compared(byte_offset) } else { None };
                let style = if is_selected {
                    Style::default().bg(Color::Yellow).fg(Color::Black).add_modifier(Modifier::BOLD)
                } else if compared == Some(Recorded::Changed) {
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
                } else if compared == Some(Recorded::Missing) {
                    Style::default().fg(Color::Magenta)
                } else if is_annotated {
                    Style::default().fg(Color::Cyan)
                } else {
                    Style::default().fg(Color::White)
                };

                let cell = if segment.mask[byte_offset] == 0 { "--".to_owned() } else { format!("{byte:02X}") };

                spans.push(Span::styled(cell, style));
                spans.push(Span::raw(" "));
            }

            // Add extra space in middle
            if i == 7 {
                spans.push(Span::raw(" "));
            }
        }

        // ASCII representation
        spans.push(Span::raw(" "));
        for i in 0..16 {
            let byte_offset = offset + i;
            if byte_offset >= segment.data.len() {
                spans.push(Span::raw(" "));
            } else {
                let byte = segment.data[byte_offset];
                let ch = if segment.mask[byte_offset] == 0 {
                    ' '
                } else if byte.is_ascii_graphic() || byte == b' ' {
                    byte as char
                } else {
                    '.'
                };

                let is_selected = byte_offset == app.navigation().selected_byte_offset && focused;

                let style = if is_selected {
                    Style::default().bg(Color::Yellow).fg(Color::Black).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::DarkGray)
                };

                spans.push(Span::styled(ch.to_string(), style));
            }
        }

        lines.push(Line::from(spans));
    }

    // Info line at bottom showing annotation if cursor is on one
    let selected_byte_offset = app.navigation().selected_byte_offset;

    // What the record holds for the byte under the cursor.
    let record_text = match (recorded, segment.compared(selected_byte_offset)) {
        (false, _) | (_, None) => String::new(),
        (true, Some(Recorded::Missing)) if segment.recorded_mask[selected_byte_offset] == 0 => {
            " | Recorded: none".to_owned()
        }
        (true, Some(compared)) => format!(
            " | Recorded: 0x{:02X} (mask 0x{:02X}){}",
            segment.recorded[selected_byte_offset],
            segment.recorded_mask[selected_byte_offset],
            if compared == Recorded::Same { "" } else { ", differs" }
        ),
    };

    let info_text = if let Some(ann) = app.get_annotation_at_offset(selected_byte_offset) {
        format!("Parameter: {} (offset: {}, {} bits){record_text}", ann.name, ann.offset, ann.size_bits)
    } else {
        let byte_val = segment.data.get(selected_byte_offset).copied();

        if let Some(b) = byte_val {
            format!(
                "Offset: 0x{:04X} | Value: 0x{:02X} ({}) | Write mask: 0x{:02X}{record_text} | Line {}/{}",
                selected_byte_offset,
                b,
                b,
                segment.mask[selected_byte_offset],
                selected_byte_offset / 16 + 1,
                total_lines
            )
        } else {
            String::new()
        }
    };

    lines.push(Line::from(Span::styled(info_text, Style::default().fg(Color::Cyan))));

    let paragraph = Paragraph::new(lines);
    frame.render_widget(paragraph, inner);
}

/// Maximum visible items in dropdown (must match App::DROPDOWN_VISIBLE_ITEMS)
const DROPDOWN_VISIBLE_ITEMS: usize = 12;

fn render_dropdown_popup(
    frame: &mut Frame,
    options: &[(i64, String)],
    selected_idx: usize,
    scroll_offset: usize,
    title: &str,
) {
    let max_width = options.iter().map(|(_, t)| t.len()).max().unwrap_or(10) + 8;
    let visible_count = options.len().min(DROPDOWN_VISIBLE_ITEMS);
    let height = (visible_count + 2) as u16;
    let width = (max_width as u16).min(50);

    let area = frame.area();
    let popup_area =
        Rect { x: area.width.saturating_sub(width) / 2, y: area.height.saturating_sub(height) / 2, width, height };

    // Styling a block changes colours but retains the symbols already drawn
    // underneath it. Clear the cell contents before painting the modal.
    frame.render_widget(Clear, popup_area);
    frame.render_widget(Block::default().style(Style::default().bg(Color::Black)), popup_area);

    // Show scroll indicators in title
    let has_more_above = scroll_offset > 0;
    let has_more_below = scroll_offset + visible_count < options.len();
    let title = match (has_more_above, has_more_below) {
        (true, true) => format!(" ▲ {title} ▼ "),
        (true, false) => format!(" ▲ {title} "),
        (false, true) => format!(" {title} ▼ "),
        (false, false) => format!(" {title} "),
    };

    let block = Block::default().borders(Borders::ALL).border_style(Style::default().fg(Color::Yellow)).title(title);

    let inner = block.inner(popup_area);
    frame.render_widget(block, popup_area);

    // Only show items within the visible window
    let visible_options = options.iter().enumerate().skip(scroll_offset).take(visible_count);

    let items: Vec<ListItem> = visible_options
        .map(|(i, (_, text))| {
            let is_selected = i == selected_idx;
            let style = if is_selected {
                Style::default().bg(Color::Yellow).fg(Color::Black).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            let prefix = if is_selected { "● " } else { "  " };
            ListItem::new(Line::from(vec![Span::styled(prefix, style), Span::styled(text.clone(), style)]))
        })
        .collect();

    let list = List::new(items);
    frame.render_widget(list, inner);
}

/// A status message on a line `width` cells wide. One that does not fit,
/// or has more than one line, is cut and says where to read the rest.
fn status_line_text(message: &str, width: usize) -> String {
    const HINT: &str = " … M: full message";

    let text = format!(" {message}");
    if UnicodeWidthStr::width(text.as_str()) <= width && !text.contains('\n') {
        return text;
    }

    let first = text.lines().next().unwrap_or_default();
    let room = width.saturating_sub(UnicodeWidthStr::width(HINT));
    let mut shown = String::new();
    let mut used = 0;
    for character in first.chars() {
        let character_width = UnicodeWidthChar::width(character).unwrap_or(0);
        if used + character_width > room {
            break;
        }
        shown.push(character);
        used += character_width;
    }

    format!("{shown}{HINT}")
}

fn render_status(frame: &mut Frame, area: Rect, app: &App) {
    // Cached on App: counting means hashing every visible ref id,
    // far too expensive per frame on large products.
    let visible_params = app.product_view().visible_param_count;
    let visible_objs = app.product_view().visible_obj_count;

    // Feedback (export result, input error) displaces the key hints
    // until the next message replaces it.
    if let Some(message) = app.navigation().status_message.as_deref() {
        let text = status_line_text(message, usize::from(area.width));
        let status = Paragraph::new(text).style(Style::default().fg(Color::Black).bg(Color::Yellow));
        frame.render_widget(status, area);

        return;
    }

    let help = match (&app.navigation().edit_mode, app.navigation().current_tab, app.navigation().focus) {
        (EditMode::EnumDropdown { .. }, _, _) => "↑/↓: Select | Enter: Confirm | Esc: Cancel",
        (EditMode::NumberInput { .. }, _, _) => "Type number | Enter: Confirm | Esc: Cancel",
        (EditMode::FloatInput { .. }, _, _) => "Type number | Enter: Confirm | Esc: Cancel",
        (EditMode::TextInput { .. }, _, _) => "Type text | Enter: Confirm | Esc: Cancel",
        (EditMode::NetNameInput { .. }, _, _) => "Type group-address name | Enter: Confirm | Esc: Cancel",
        (EditMode::LanguageSelect { .. }, _, _) => "↑/↓: Select language | Enter: Apply | Esc: Cancel",
        (EditMode::GroupAddressInput { .. }, _, _) => {
            "Type group address(es), comma-separated, first one sends | Enter: Confirm | Esc: Cancel"
        }
        (EditMode::ObjectFlagsInput { .. }, _, _) => {
            "Edit C/R/W/T/U/I as 1, 0, or -; P as system/high/alarm/low/- | Enter: Confirm | Esc: Cancel"
        }
        // Each legend names the keys of the moment, few enough to fit;
        // `?` lists every key.
        (EditMode::None, _, Focus::Project) => {
            "?: Help | Enter: Open/edit | a: Add | N/n: Area/line | m: Move | T: Settings | x: Delete | e: Save | p: Program | i: Interface"
        }
        (EditMode::None, _, Focus::Tabs) => {
            "?: Help | ←/→: Tab | Tab: Focus | e: Save | p: Program | t: Tasks | i: Interface | o: Project | q: Quit"
        }
        (EditMode::None, MainTab::Parameters, Focus::Sidebar) => {
            "?: Help | ↑/↓: Navigate | Enter: Expand | h: Changes | e: Save | Tab: Focus | q: Quit"
        }
        (EditMode::None, MainTab::Parameters, Focus::Content) => {
            "?: Help | ↑/↓: Navigate | Enter: Edit | h: Changes | e: Save | Tab: Focus | q: Quit"
        }
        (EditMode::None, MainTab::CommObjects, Focus::Content) => {
            "?: Help | Enter: Group addresses | f: Flags | s: Net security | d: Data Secure | e: Save | Tab: Focus"
        }
        (EditMode::None, MainTab::CommObjects, Focus::Sidebar) => {
            // Shouldn't happen
            "?: Help | Tab: Focus | q: Quit"
        }
        (EditMode::None, MainTab::Memory, Focus::Sidebar) => {
            "?: Help | ↑/↓: Select segment | Enter: View | Tab: Focus | q: Quit"
        }
        (EditMode::None, MainTab::Procedure, _) => "?: Help | ↑/↓/PgUp/PgDn: Select step | Tab: Focus | q: Quit",
        (EditMode::None, MainTab::Memory, Focus::Content) => "?: Help | arrows: Navigate bytes | Tab: Focus | q: Quit",
    };

    // Build device info string from master data
    let secure_state =
        match (app.product_view().product_supports_data_secure(), app.product_view().data_secure_enabled()) {
            (false, false) => "DS unsupported",
            (false, true) => "DS invalid",
            (true, false) => "DS supported/off",
            (true, true) => "DS supported/on",
        };

    let secure_state = match app.product_view().rf_summary() {
        Some(rf) => format!("{secure_state} | {rf}"),
        None => secure_state.to_string(),
    };

    let device_info = if let Some(model) = app.product_view().management_model() {
        let first_obj =
            app.product_view().first_app_object_idx().map_or_else(|| "?".to_string(), |index| index.to_string());

        format!(
            " Params: {} | Objects: {} | {} | ObjIdx: {} | {} ",
            visible_params, visible_objs, model, first_obj, secure_state
        )
    } else {
        format!(" Params: {} | Objects: {} | {} ", visible_params, visible_objs, secure_state)
    };

    let status = Paragraph::new(Line::from(vec![
        Span::styled(device_info, Style::default().fg(Color::DarkGray)),
        Span::styled("│ ", Style::default().fg(Color::DarkGray)),
        Span::styled(help, Style::default().fg(Color::Cyan)),
    ]));

    frame.render_widget(status, area);
}

fn render_programming_dialog(frame: &mut Frame, app: &App) {
    let Some(dialog) = app.operations().programming_dialog() else { return };
    let area = fixed_centered_rect(86, 19, frame.area());

    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(Style::default().bg(Color::Black)), area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .title(" Program device ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let chunks = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(5),
        Constraint::Length(1),
        Constraint::Length(2),
        Constraint::Min(1),
        Constraint::Length(1),
    ])
    .split(inner);

    let target = if dialog.operation.supports_affected_target() {
        let selected = match dialog.target {
            ProgrammingTarget::Selected => "[Selected device]",
            ProgrammingTarget::Affected => " Selected device ",
        };
        let affected = if dialog.target == ProgrammingTarget::Affected { "[All affected]" } else { " All affected " };
        format!("Target: {selected}  {affected}")
    } else {
        "Target: [Selected device]  (this operation requires one device)".into()
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(target).style(Style::default().fg(Color::White)),
            Line::from(format!("Configured IA: {}", dialog.desired_address)).style(Style::default().fg(Color::Gray)),
        ]),
        chunks[0],
    );

    let selected_background = Color::Rgb(88, 78, 48);
    let items = ProgrammingOperation::ALL
        .into_iter()
        .enumerate()
        .map(|(index, operation)| {
            let active = operation == dialog.operation;
            let marker = if active { "▶" } else { " " };
            let style = if active {
                Style::default().fg(Color::White).bg(selected_background).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Gray)
            };

            ListItem::new(format!("{marker} {}. {}", index + 1, operation.label())).style(style)
        })
        .collect::<Vec<_>>();
    frame.render_widget(List::new(items), chunks[1]);

    frame.render_widget(
        Paragraph::new(dialog.operation.description()).style(Style::default().fg(Color::White)),
        chunks[2],
    );

    let address_note = if dialog.operation == ProgrammingOperation::OverwriteIndividualAddress {
        match &dialog.overwrite_address_input {
            Some(input) => format!("Current IA: [{input}█]  →  Project IA: {}", dialog.desired_address),
            None => "Current IA: press Enter to specify it".into(),
        }
    } else {
        String::new()
    };
    let detail = dialog
        .overwrite_address_error
        .as_ref()
        .map_or_else(|| app.programming_effect_summary().unwrap_or_default(), Clone::clone);
    let detail_style = if dialog.overwrite_address_error.is_some() {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(address_note).style(Style::default().fg(Color::Yellow)),
            Line::from(detail).style(detail_style),
        ]),
        chunks[3],
    );

    let help = if dialog.overwrite_address_input.is_some() {
        "Enter: Overwrite | Backspace: Edit | Esc: Back"
    } else {
        "↑/↓ or 1–5: Operation | ←/→: Target | Enter: Start | Esc: Cancel"
    };
    frame.render_widget(
        Paragraph::new(help).alignment(Alignment::Center).style(Style::default().fg(Color::Cyan)),
        chunks[5],
    );
}

/// The menu of tasks that load nothing. Most of them only read, so the
/// dialog is drawn as a choice, not as the warning an unload is.
fn render_device_task_menu(frame: &mut Frame, app: &App) {
    let Some(selected) = app.operations().device_task_menu() else { return };

    let area = fixed_centered_rect(72, 12, frame.area());

    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(Style::default().bg(Color::Black)), area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .title(" Device ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let chunks = Layout::vertical([
        Constraint::Length(DeviceTask::ALL.len() as u16),
        Constraint::Length(1),
        Constraint::Min(2),
        Constraint::Length(1),
    ])
    .split(inner);

    let items: Vec<ListItem> = DeviceTask::ALL
        .into_iter()
        .enumerate()
        .map(|(index, task)| {
            let active = task == selected;

            let marker = if active { "▶ " } else { "  " };
            let style = if active {
                Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };

            ListItem::new(format!("{marker}{} {}", index + 1, task.label())).style(style)
        })
        .collect();
    frame.render_widget(List::new(items), chunks[0]);

    frame.render_widget(
        Paragraph::new(selected.description()).style(Style::default().fg(Color::Gray)).wrap(Wrap { trim: true }),
        chunks[2],
    );
    frame.render_widget(
        Paragraph::new("↑/↓ or 1–4: Select | Enter: Start | Esc: Cancel")
            .alignment(Alignment::Center)
            .style(Style::default().fg(Color::Cyan)),
        chunks[3],
    );
}

/// The chooser of the interface the bus is reached through: the one in
/// use, then what the search found, one line each.
fn render_interface_menu(frame: &mut Frame, operations: &OperationUi, in_use: Option<String>) {
    let Some(menu) = operations.interface_menu() else { return };
    if let Some(form) = menu.credentials() {
        return render_credential_form(frame, form);
    }
    if let Some(form) = menu.routing() {
        return render_routing_form(frame, form);
    }

    let watch = operations.interfaces();
    let highlighted = operations.highlighted_interface();
    let line = |is_highlighted: bool, colour: Color, label: String| {
        let marker = if is_highlighted { "▶ " } else { "  " };
        let style = if is_highlighted {
            Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(colour)
        };

        ListItem::new(format!("{marker}{label}")).style(style)
    };

    let mut items: Vec<ListItem> = Vec::new();
    if !menu.answers_operation() {
        let label = "automatic — the interface of the project that is nearest to the device";
        items.push(line(highlighted.is_none(), Color::White, label.to_owned()));
    }
    items.extend(operations.listed_interfaces().map(|known| {
        let gone = if known.is_missing() { " — does not answer" } else { "" };
        let colour = if known.is_missing() { Color::DarkGray } else { Color::White };

        line(highlighted == Some(&known.interface), colour, format!("{}{gone}", interface_label(&known.interface)))
    }));

    if operations.listed_interfaces().next().is_none() {
        let text = if watch.has_searched() { "  No interface found" } else { "  Searching the networks and USB…" };
        items.push(ListItem::new(text).style(Style::default().fg(Color::Yellow)));
    }
    items.extend(watch.notes().iter().map(|note| ListItem::new(format!("  {note}")).style(Color::Red)));

    // The list scrolls where the screen does not hold it.
    let rows = items.len().clamp(2, 14) as u16;
    let area = fixed_centered_rect(110, rows + 5, frame.area());

    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(Style::default().bg(Color::Black)), area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .title(" Interface ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let chunks =
        Layout::vertical([Constraint::Length(1), Constraint::Length(1), Constraint::Min(1), Constraint::Length(1)])
            .split(inner);

    let heading = if menu.answers_operation() {
        "Which of these belongs to this installation?".to_owned()
    } else {
        format!("In use: {}", in_use.as_deref().unwrap_or("none"))
    };
    frame.render_widget(Paragraph::new(heading).style(Style::default().fg(Color::Gray)), chunks[0]);

    let selected = operations.listed_interfaces().position(|known| highlighted == Some(&known.interface));
    let first = usize::from(!menu.answers_operation());
    let mut state = ListState::default().with_selected(Some(selected.map_or(0, |index| index + first)));
    frame.render_stateful_widget(List::new(items), chunks[2], &mut state);

    let keys = if menu.answers_operation() {
        "↑/↓: Select | Enter: Use for now | k: Use from now on | a: All devices | Esc: Back"
    } else {
        "↑/↓: Select | Enter: Use | d: Device itself | m: Routing | a: All | r: Search now | n: Networks | Esc: Cancel"
    };
    frame.render_widget(
        Paragraph::new(keys).alignment(Alignment::Center).style(Style::default().fg(Color::Cyan)),
        chunks[3],
    );
}

/// What gets into a secured interface.
fn render_credential_form(frame: &mut Frame, form: &CredentialForm) {
    let area = fixed_centered_rect(84, 10, frame.area());

    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(Style::default().bg(Color::Black)), area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .title(format!(" Secure tunnel: {} ", form.interface.name));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let masked = |text: &str| "*".repeat(text.chars().count());
    let texts = [form.entered.user.clone(), masked(&form.entered.password), masked(&form.entered.authentication_code)];

    let mut lines: Vec<Line> = Vec::new();
    for (index, (label, text)) in CredentialForm::LABELS.iter().zip(texts).enumerate() {
        let (marker, cursor, colour) =
            if index == form.field { ("▶", "_", Color::Cyan) } else { (" ", "", Color::White) };
        lines.push(Line::styled(format!("{marker} {label}: {text}{cursor}"), Style::default().fg(colour)));
    }
    lines.push(Line::default());
    if form.entered.authentication_code.is_empty() {
        let warning = "  Without the code nothing proves that this is the right interface.";
        lines.push(Line::styled(warning, Style::default().fg(Color::Yellow)));
    }
    if let Some(error) = &form.error {
        lines.push(Line::styled(format!("  {error}"), Style::default().fg(Color::Red)));
    }

    let chunks = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(inner);
    frame.render_widget(Paragraph::new(lines), chunks[0]);
    frame.render_widget(
        Paragraph::new("Tab/↑/↓: Field | Enter: Use until the project is closed | Esc: Back")
            .alignment(Alignment::Center)
            .style(Style::default().fg(Color::Cyan)),
        chunks[1],
    );
}

fn render_routing_form(frame: &mut Frame, form: &RoutingForm) {
    let area = fixed_centered_rect(100, 10 + form.warnings.len().max(1) as u16, frame.area());

    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(Style::default().bg(Color::Black)), area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .title(" KNXnet/IP routing ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines: Vec<Line> = Vec::new();
    for (index, (label, text)) in RoutingForm::LABELS.iter().zip(form.texts()).enumerate() {
        let (marker, cursor, colour) =
            if index == form.field { ("▶", "_", Color::Cyan) } else { (" ", "", Color::White) };
        lines.push(Line::styled(format!("{marker} {label}: {text}{cursor}"), Style::default().fg(colour)));
    }
    lines.push(Line::default());
    lines.extend(form.warnings.iter().map(|warning| Line::styled(format!("  {warning}"), Color::Yellow)));
    lines.extend(form.error.iter().map(|error| Line::styled(format!("  {error}"), Color::Red)));

    let keys = if form.warnings.is_empty() {
        "Tab/↑/↓: Field | Enter: Use | Esc: Cancel"
    } else {
        "Enter: Use it all the same | Esc: Cancel"
    };
    let chunks = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(inner);
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[0]);
    frame.render_widget(
        Paragraph::new(keys).alignment(Alignment::Center).style(Style::default().fg(Color::Cyan)),
        chunks[1],
    );
}

fn render_unload_confirmation(frame: &mut Frame, app: &App) {
    let Some(selected) = app.operations().unload_confirmation() else { return };
    let area = fixed_centered_rect(72, 12, frame.area());

    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(Style::default().bg(Color::Black)), area);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))
        .title(" ⚠ Unload device ");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let chunks = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
    ])
    .split(inner);

    frame.render_widget(
        Paragraph::new("This changes the physical device and updates its project programming status.")
            .style(Style::default().fg(Color::Yellow))
            .wrap(Wrap { trim: true }),
        chunks[0],
    );

    let items: Vec<ListItem> = UnloadScope::ALL
        .into_iter()
        .map(|scope| {
            let active = scope == selected;
            let marker = if active { "▶ " } else { "  " };
            let style = if active {
                Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };

            ListItem::new(format!("{marker}{}", scope.label())).style(style)
        })
        .collect();
    frame.render_widget(List::new(items), chunks[1]);

    let effect = match selected {
        UnloadScope::Application => "Removes application configuration. IA, Security Mode and Tool Key are retained.",
        UnloadScope::All => {
            "Factory reset: IA becomes 15.15.255, Security Mode is disabled, and the commissioned Tool Key is removed (FDSK becomes active)."
        }
    };
    frame.render_widget(Paragraph::new(effect).style(Style::default().fg(Color::Gray)), chunks[3]);
    frame.render_widget(
        Paragraph::new("↑/↓: Select | Enter: Confirm unload | Esc: Cancel")
            .alignment(Alignment::Center)
            .style(Style::default().fg(Color::Cyan)),
        chunks[4],
    );
}

/// The programming popup: the tasks already done, the one in flight,
/// and a progress gauge over the whole procedure.
fn render_operation_popup(frame: &mut Frame, app: &mut App) {
    let (Some(operation), Some(popup_state)) = (app.operation(), app.operation_popup()) else { return };

    let popup = programming_popup_area(frame.area());

    // Styling a block changes the cells' colours but deliberately leaves their
    // symbols intact. Clear first so text from the editor cannot bleed through
    // otherwise-empty parts of the modal.
    frame.render_widget(Clear, popup);
    frame.render_widget(Block::default().style(Style::default().bg(Color::Black)), popup);

    let verb = match operation.request() {
        OperationRequest::Program { .. } => "Programming",
        OperationRequest::Unload { .. } => "Unloading",
        OperationRequest::Task { task: DeviceTask::Compare | DeviceTask::CompareAll, .. } => "Comparing",
        OperationRequest::Task { task: DeviceTask::Info, .. } => "Asking",
        OperationRequest::Task { task: DeviceTask::Read, .. } => "Reading",
        OperationRequest::Task { task: DeviceTask::Restart, .. } => "Restarting",
    };

    let (border, title) = match (operation.result(), operation.request()) {
        (None, _) => (Color::Cyan, format!(" ⚡ {verb} device ")),
        // What a comparison, a device info or a read found is the result
        // itself, and is titled by what it is.
        (Some(Ok(_)), OperationRequest::Task { task: DeviceTask::Compare | DeviceTask::CompareAll, .. }) => {
            (Color::Green, " ✔ Comparison ".to_owned())
        }
        (Some(Ok(_)), OperationRequest::Task { task: DeviceTask::Info, .. }) => {
            (Color::Green, " ✔ Device info ".to_owned())
        }
        (Some(Ok(_)), OperationRequest::Task { task: DeviceTask::Read, .. }) => {
            (Color::Green, " ✔ Adjusted parameters ".to_owned())
        }
        (Some(Ok(_)), _) => (Color::Green, format!(" ✔ {verb} complete ")),
        (Some(Err(_)), _) => (Color::Red, format!(" ✘ {verb} failed ")),
    };

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border).add_modifier(Modifier::BOLD))
        .title(title);
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(4),    // task history + current
            Constraint::Length(1), // spacer
            Constraint::Length(2), // gauge
            Constraint::Length(1), // footer
        ])
        .split(inner);

    // Once finished, the result owns the full task viewport. Keeping history
    // here used to leave exactly one row for the error, which defeated wrapping
    // even if the paragraph itself was configured to wrap.
    let (_result_scroll, maximum_result_scroll) = if let Some(result) = operation.result() {
        let (message, style) = match result {
            Ok(summary) => (summary, Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            Err(error) => (error, Style::default().fg(Color::Red)),
        };

        render_operation_result(frame, chunks[0], message, style, &operation.warnings(), popup_state.result_scroll)
    } else {
        // While running, retain as many completed tasks as fit above the
        // current task and the optional programming-button prompt.
        let task_rows = chunks[0].height as usize;
        let mut lines: Vec<Line> = Vec::new();

        // The prompt, wrapped to the dialog: a finding names a device and
        // addresses, and would run past the border on one line.
        let width = usize::from(chunks[0].width);

        let mut prompt: Vec<Line> = Vec::new();
        let say = |prompt: &mut Vec<Line>, text: &str, style: Style| {
            prompt.extend(
                wrap_indented(text, "    ", width).into_iter().map(|line| Line::from(Span::styled(line, style))),
            );
        };
        let yellow = Style::default().fg(Color::Yellow);
        let cyan = Style::default().fg(Color::Cyan);
        let red = Style::default().fg(Color::Red);
        let bold = Style::default().fg(Color::White).add_modifier(Modifier::BOLD);

        match operation.prompt() {
            Some(Prompt::Assignment { serial_number, interface, .. }) => {
                say(&mut prompt, "Press the programming button on exactly one device.", yellow);

                if let Some(serial) = serial_number {
                    prompt.push(Line::from(vec![
                        Span::styled("    Known serial: ", Style::default().fg(Color::Gray)),
                        Span::styled(format_serial(serial), bold),
                        Span::styled("  — press s to use it instead", cyan),
                    ]));
                }

                if *interface {
                    let text = "No button on the USB interface? Press i to put it into programming mode.";
                    say(&mut prompt, text, cyan);
                }
            }
            Some(Prompt::AccessKey { device, level }) => {
                let text = format!("{device} grants only access level {level}; enter its access key (8 hex digits):");
                say(&mut prompt, &text, yellow);
                let masked = "*".repeat(popup_state.input.len());
                prompt.push(Line::from(Span::styled(format!("    Key: {masked}_"), bold)));
            }
            Some(Prompt::Certificate { device, serial }) => {
                let text = format!(
                    "{device} ({}) answers none of the project's keys; enter its certificate or FDSK:",
                    format_serial(serial)
                );
                say(&mut prompt, &text, yellow);
                say(&mut prompt, &format!("Certificate: {}_", popup_state.input), bold);
            }
            Some(Prompt::Question { device, question }) => {
                say(&mut prompt, &question.finding(device), yellow);

                // Two ways lead on where the device was found by its serial
                // number, so the question says which key takes which.
                let keys = if question.takes_serial_number() {
                    " y: by its programming button, s: by its serial number."
                } else {
                    ""
                };
                say(&mut prompt, &format!("{}{keys}", question.text()), bold);
            }
            Some(Prompt::Interface(request)) => {
                say(&mut prompt, "No interface can be used without asking.", yellow);

                // Those that are merely unknown are in the chooser.
                let known = request.refused.iter().filter(|refused| refused.reason != Refusal::Unknown);
                for refused in known {
                    say(&mut prompt, &format!("{}: {}", refused.found.name, refused.reason), red);
                }

                let unknown = request.refused.iter().filter(|refused| refused.reason == Refusal::Unknown).count();
                if unknown > 0 {
                    say(&mut prompt, &format!("{unknown} found that the project does not know."), yellow);
                }
                for note in &request.notes {
                    say(&mut prompt, note, red);
                }
            }
            None => {}
        }

        if let Some(error) = &popup_state.error {
            say(&mut prompt, error, red);
        }

        let history = task_rows.saturating_sub(1 + prompt.len());

        for label in operation.past().iter().rev().take(history).rev() {
            lines.push(Line::from(vec![
                Span::styled("  ✔ ", Style::default().fg(Color::Green)),
                Span::styled(label.clone(), Style::default().fg(Color::Gray)),
            ]));
        }

        const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

        if let Some(label) = operation.current() {
            let frame_glyph = SPINNER[popup_state.spinner % SPINNER.len()];
            let mut spans = vec![
                Span::styled(format!("  {frame_glyph} "), Style::default().fg(Color::Cyan)),
                Span::styled(label.to_owned(), Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
            ];

            if let Some((done, total)) = operation.data() {
                spans.push(Span::styled(format!("  {done}/{total} B"), Style::default().fg(Color::Cyan)));
            }

            lines.push(Line::from(spans));
        }

        lines.extend(prompt);
        frame.render_widget(Paragraph::new(lines), chunks[0]);
        (0, 0)
    };

    // The gauge: overall procedure progress, byte-blended.
    let (index, total) = operation.step();

    let label = match operation.prompt() {
        _ if operation.result().is_some() => "done".to_string(),
        Some(Prompt::AccessKey { .. }) => "waiting for the access key…".to_string(),
        Some(Prompt::Certificate { .. }) => "waiting for the certificate…".to_string(),
        Some(Prompt::Question { .. }) => "waiting for a decision…".to_string(),
        Some(Prompt::Interface(_)) => "waiting for an interface…".to_string(),
        Some(Prompt::Assignment { .. }) => "polling programming mode…".to_string(),
        None if total == 0 => "preparing…".to_string(),
        None => format!("step {}/{}", index + 1, total),
    };

    let gauge = Gauge::default()
        .gauge_style(Style::default().fg(border).bg(Color::DarkGray).add_modifier(Modifier::BOLD))
        .percent(operation.percent())
        .label(label);
    frame.render_widget(gauge, chunks[2]);

    let footer = match (operation.prompt(), operation.request()) {
        // A read that found the device holding other values offers them.
        _ if operation.read_differs() => "a: take the differing values over | ↑/↓: scroll | Enter/Esc: close",
        _ if operation.result().is_some() && maximum_result_scroll > 0 && inner.width >= 54 => {
            "↑/↓ PgUp/PgDn Home/End: scroll | Enter/Esc: close"
        }
        _ if operation.result().is_some() && maximum_result_scroll > 0 => "↑↓ PgUp/PgDn · Enter/Esc close",
        _ if operation.result().is_some() => "Enter / Esc: close",
        (Some(Prompt::AccessKey { .. }), _) => "Enter: use key (stored for the device) | Esc: decline",
        (Some(Prompt::Certificate { .. }), _) => "Enter: use certificate (stored for the device) | Esc: decline",
        (Some(Prompt::Question { .. }), _) if operation.takes_serial_number() => {
            "y: programming button | s: serial number | r: try again | n/Esc: decline"
        }
        (Some(Prompt::Question { question, .. }), _) if question.can_retry() => {
            "y: programming button | r: try again | n/Esc: decline"
        }
        (Some(Prompt::Question { .. }), _) => "y: yes, go on | n/Esc: decline",
        (Some(Prompt::Interface(_)), _) => "Enter: choose an interface | Esc: cancel",
        (Some(Prompt::Assignment { serial_number: Some(_), interface: true, .. }), _) => {
            "s: use shown serial | i: interface into programming mode | Esc: cancel assignment"
        }
        (Some(Prompt::Assignment { serial_number: Some(_), interface: false, .. }), _) => {
            "s: use shown serial | Esc: cancel assignment"
        }
        (Some(Prompt::Assignment { serial_number: None, interface: true, .. }), _) => {
            "i: interface into programming mode | Esc: cancel assignment"
        }
        (Some(Prompt::Assignment { serial_number: None, interface: false, .. }), _) => {
            "waiting for programming button | Esc: cancel assignment"
        }
        (None, OperationRequest::Program { .. }) => "programming — hands off the keyboard",
        (None, OperationRequest::Unload { .. }) => "unloading — hands off the keyboard",
        (None, OperationRequest::Task { .. }) => "talking to the device — hands off the keyboard",
    };

    frame.render_widget(
        Paragraph::new(footer).alignment(Alignment::Center).style(Style::default().fg(Color::Gray)),
        chunks[3],
    );

    // A resize changes the number of wrapped rows. Persist the clamped value
    // only after the immutable borrow has served the whole frame.
    app.clamp_operation_result_scroll(maximum_result_scroll);
}

fn render_startup_status_popup(frame: &mut Frame, app: &App) {
    let ratio = app.startup_status_ratio();
    let Some(status) = app.startup_status() else { return };
    let failed = status.error.is_some();
    let popup = if failed { programming_popup_area(frame.area()) } else { fixed_centered_rect(72, 9, frame.area()) };

    frame.render_widget(Clear, popup);
    frame.render_widget(Block::default().style(Style::default().bg(Color::Black)), popup);
    let (border, title) = if failed {
        (Color::Red, " ✘ Programming status failed ")
    } else {
        (Color::Cyan, " Calculating programming status ")
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border).add_modifier(Modifier::BOLD))
        .title(title);
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    if let Some(error) = &status.error {
        let chunks = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).split(inner);
        frame.render_widget(
            Paragraph::new(error.as_str()).style(Style::default().fg(Color::Red)).wrap(Wrap { trim: false }),
            chunks[0],
        );
        frame.render_widget(
            Paragraph::new("Enter / Esc: close · r: reload the project")
                .alignment(Alignment::Center)
                .style(Style::default().fg(Color::Gray)),
            chunks[1],
        );
        return;
    }

    let chunks =
        Layout::vertical([Constraint::Length(2), Constraint::Length(1), Constraint::Length(2), Constraint::Length(1)])
            .split(inner);
    const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                format!("{} ", SPINNER[app.status_spinner() % SPINNER.len()]),
                Style::default().fg(Color::Cyan),
            ),
            Span::styled(status.current.clone(), Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
        ]))
        .alignment(Alignment::Center),
        chunks[0],
    );
    frame.render_widget(
        Gauge::default()
            .gauge_style(Style::default().fg(Color::Cyan).bg(Color::DarkGray).add_modifier(Modifier::BOLD))
            .percent(ratio)
            .label(format!("{}/{} steps", status.completed, status.total)),
        chunks[2],
    );
    frame.render_widget(
        Paragraph::new("Reading project data only — no bus access")
            .alignment(Alignment::Center)
            .style(Style::default().fg(Color::Gray)),
        chunks[3],
    );
}

/// Render a completed result independently from task history and return the
/// visible and maximum scroll rows. We wrap into owned lines first so the
/// upper bound remains stable without relying on Ratatui's unstable line-count
/// API.
fn render_operation_result(
    frame: &mut Frame,
    area: Rect,
    message: &str,
    style: Style,
    warnings: &[String],
    requested_scroll: u16,
) -> (u16, u16) {
    let mut lines = download_result_lines(message, area.width, style);

    // A load warning says the device was left otherwise than the project
    // asks, so it follows the result itself, after an empty row.
    if !warnings.is_empty() {
        let warning = Style::default().fg(Color::Yellow);
        lines.push(Line::default());

        for text in warnings {
            lines.extend(download_result_lines(&format!("⚠ {text}"), area.width, warning));
        }
    }

    let maximum = lines.len().saturating_sub(area.height as usize).min(u16::MAX as usize) as u16;
    let scroll = requested_scroll.min(maximum);
    frame.render_widget(Paragraph::new(lines).scroll((scroll, 0)), area);
    (scroll, maximum)
}

fn download_result_lines(message: &str, width: u16, style: Style) -> Vec<Line<'static>> {
    wrap_result_text(message, usize::from(width.max(1)))
        .into_iter()
        .map(|line| Line::from(Span::styled(line, style)))
        .collect()
}

/// Word-wrap an error chain by terminal-cell width, preserving authored line
/// breaks and indentation. Long paths and identifiers are split as a last
/// resort instead of disappearing beyond the right edge.
fn wrap_result_text(message: &str, width: usize) -> Vec<String> {
    let normalized = message.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines = Vec::new();

    for source in normalized.split('\n') {
        if source.trim().is_empty() {
            lines.push(String::new());
            continue;
        }

        let indent: String = source.chars().take_while(|character| character.is_whitespace()).collect();
        let indent_width = UnicodeWidthStr::width(indent.as_str());
        let (prefix, available) =
            if indent_width < width { (indent.as_str(), width - indent_width) } else { ("", width) };
        let mut current = String::new();
        let mut current_width = 0;

        for word in source.split_whitespace() {
            let word_width = UnicodeWidthStr::width(word);
            if word_width <= available {
                if current_width > 0 && current_width + 1 + word_width > available {
                    lines.push(format!("{prefix}{current}"));
                    current.clear();
                    current_width = 0;
                }
                if current_width > 0 {
                    current.push(' ');
                    current_width += 1;
                }
                current.push_str(word);
                current_width += word_width;
                continue;
            }

            if !current.is_empty() {
                lines.push(format!("{prefix}{current}"));
                current.clear();
                current_width = 0;
            }
            let mut chunks = split_word_at_terminal_width(word, available).into_iter().peekable();
            while let Some((chunk, chunk_width)) = chunks.next() {
                if chunks.peek().is_some() {
                    lines.push(format!("{prefix}{chunk}"));
                } else {
                    current = chunk;
                    current_width = chunk_width;
                }
            }
        }

        if !current.is_empty() {
            lines.push(format!("{prefix}{current}"));
        }
    }

    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn split_word_at_terminal_width(word: &str, width: usize) -> Vec<(String, usize)> {
    let mut chunks = Vec::new();
    let mut current = String::new();
    let mut current_width = 0;

    for character in word.chars() {
        let character_width = UnicodeWidthChar::width(character).unwrap_or(0);
        if current_width > 0 && current_width + character_width > width {
            chunks.push((std::mem::take(&mut current), current_width));
            current_width = 0;
        }
        current.push(character);
        current_width += character_width;
    }
    if !current.is_empty() {
        chunks.push((current, current_width));
    }
    chunks
}

fn programming_popup_area(area: Rect) -> Rect {
    // Keep a small frame of the underlying project visible while using enough
    // room for meaningful download history. Tiny terminals get the entire
    // available area instead of producing an oversized modal.
    let width = if area.width > 4 { area.width.saturating_sub(4).min(100) } else { area.width };
    let height = if area.height > 2 { area.height.saturating_sub(2).min(24) } else { area.height };

    Rect {
        x: area.x + area.width.saturating_sub(width) / 2,
        y: area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;
    use crate::app::InterfaceMenu;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use std::collections::BTreeSet;
    use zweidraehte_client::{FoundInterface, InterfaceAccess};
    use zweidraehte_editor::interface::InterfaceSearch;

    use crate::catalog_view::{
        CatalogLeafView, CatalogManufacturerView, CatalogProjectDefaults, CatalogRegistrationKind,
        CatalogRegistrationView, CatalogSectionView, PackageCatalogView,
    };

    #[test]
    fn a_status_message_that_does_not_fit_points_to_the_message_view() {
        assert_eq!(status_line_text("Saved", 40), " Saved");

        let long = "Cannot change the topology: line 1.1 still holds devices";
        let cut = status_line_text(long, 40);
        assert_eq!(UnicodeWidthStr::width(cut.as_str()), 40, "{cut}");
        assert!(cut.starts_with(" Cannot change the"), "{cut}");
        assert!(cut.ends_with(" … M: full message"), "{cut}");

        let two_lines = status_line_text("Program failed\nthe device did not answer", 80);
        assert_eq!(two_lines, " Program failed … M: full message");
    }

    fn rendered_text(terminal: &Terminal<TestBackend>) -> String {
        let buffer = terminal.backend().buffer();
        buffer
            .content()
            .chunks(buffer.area.width as usize)
            .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn catalog_dialog() -> ProjectCatalogDialog<String> {
        let certified = CatalogRegistrationView {
            kind: CatalogRegistrationKind::Certified,
            registration_number: Some("KNX-1234".into()),
            registration_date: Some("2026-08-31".into()),
        };
        let leaf = CatalogLeafView {
            selector: "sha256:abcdef:M-00FA_CI-1".into(),
            package_digest: "sha256:abcdef0123456789abcdef0123456789".into(),
            catalog_item_id: "M-00FA_CI-1".into(),
            manufacturer_id: "M-00FA".into(),
            product_id: "M-00FA_H-1_P-1".into(),
            hardware_id: "M-00FA_H-1".into(),
            hardware2program_id: "M-00FA_H-1_HP-1".into(),
            application_program_ids: vec!["M-00FA_A-0001-01-0000".into()],
            name: "Four-gang push button".into(),
            catalog_number: "1".into(),
            order_number: Some("TA-4".into()),
            medium_types: "MT-0".into(),
            mask_version: Some("MV-07B0".into()),
            supports_data_secure: Some(true),
            product_registration: certified.clone(),
            h2p_registration: certified.clone(),
            effective_registration: certified,
            instantiable: true,
            non_instantiable_reason: None,
            chain_digest: "sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".into(),
        };
        let catalog = PackageCatalogView {
            manufacturers: vec![CatalogManufacturerView {
                id: "M-00FA".into(),
                name: Some("Example Devices".into()),
                sections: vec![CatalogSectionView {
                    id: "M-00FA_CS-1".into(),
                    name: "Push buttons".into(),
                    number: "1".into(),
                    items: vec![leaf],
                    subsections: Vec::new(),
                }],
            }],
        };
        let defaults = CatalogProjectDefaults {
            existing_device_ids: BTreeSet::new(),
            existing_addresses: BTreeSet::new(),
            area: 1,
            line: 1,
        };
        let mut dialog = ProjectCatalogDialog::new(catalog, defaults);
        dialog.move_down();
        dialog.activate();
        dialog.move_down();
        dialog
    }

    #[test]
    fn responsive_width_preserves_the_preference_when_space_allows() {
        assert_eq!(responsive_left_width(34, 120, 24, 40), 34);
        assert_eq!(responsive_left_width(90, 120, 24, 40), 80);
        assert_eq!(responsive_left_width(10, 120, 24, 40), 24);
    }

    #[test]
    fn catalog_browser_shows_exact_relation_and_registration_metadata() {
        let mut dialog = catalog_dialog();
        let mut terminal = Terminal::new(TestBackend::new(124, 38)).expect("test terminal initializes");
        terminal.draw(|frame| render_project_catalog(frame, &mut dialog)).expect("catalog renders");
        let text = rendered_text(&terminal);

        assert!(text.contains("Four-gang push button"));
        assert!(text.contains("M-00FA_CI-1"));
        assert!(text.contains("M-00FA_H-1_HP-1"));
        assert!(text.contains("sha256:abcdef0123456789"));
        assert!(text.contains("Effective registration"));
        assert!(text.contains("Certified"));
        assert!(text.contains("KNX-1234"));
        assert!(text.contains("2026-08-31"));
        assert!(!text.contains("signature"));
        assert!(!text.contains("Package envelope"));
    }

    #[test]
    fn the_interface_chooser_shows_the_search_and_then_what_it_found() {
        use std::net::{Ipv4Addr, SocketAddrV4};

        let mut operations = OperationUi::default();
        operations.set_interface_menu(InterfaceMenu::default());

        let mut terminal = Terminal::new(TestBackend::new(120, 28)).expect("test terminal initializes");
        let mut draw = |operations: &OperationUi, in_use: Option<String>| {
            terminal.draw(|frame| render_interface_menu(frame, operations, in_use)).expect("the chooser renders");
            rendered_text(&terminal)
        };

        let searching = draw(&operations, None);
        assert!(searching.contains("In use: none"));
        assert!(searching.contains("Searching the networks and USB"));

        let tunnel = FoundInterface::new("Line 1", InterfaceAccess::Ip {
            control: SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 20), 3671),
            tunnelling: true,
            routing: None,
            device_management: None,
            secured: Default::default(),
        });
        let usb = FoundInterface::new("Stick", InterfaceAccess::Usb {
            vendor_id: 0x147B,
            product_id: 0x5120,
            path: "/sys/hidraw3".into(),
        });
        let search = |found: &[&FoundInterface], errors: &[&str]| InterfaceSearch {
            found: found.iter().map(|interface| (*interface).clone()).collect(),
            errors: errors.iter().map(|error| (*error).to_owned()).collect(),
        };
        operations.interfaces_mut().take(search(&[&tunnel, &usb], &["USB: no access"]));

        let found = draw(&operations, Some("USB interface".to_owned()));
        assert!(found.contains("In use: USB interface"));
        assert!(found.contains("▶ automatic"));
        assert!(found.contains("  Line 1 — KNX/IP tunnel 192.168.1.20:3671"));
        assert!(found.contains("Stick — USB 147B:5120"));
        assert!(found.contains("USB: no access"));
        assert!(!found.contains("Searching"));

        operations.interfaces_mut().take(search(&[&usb], &[]));
        assert!(draw(&operations, None).contains("192.168.1.20:3671 — does not answer"));

        // A search that found nothing says so.
        let mut nothing = OperationUi::default();
        nothing.set_interface_menu(InterfaceMenu::default());
        nothing.interfaces_mut().take(InterfaceSearch::default());
        assert!(draw(&nothing, None).contains("No interface found"));
    }

    #[test]
    fn catalog_leaf_opens_a_readable_add_device_form() {
        let mut dialog = catalog_dialog();
        dialog.activate();
        let mut terminal = Terminal::new(TestBackend::new(96, 28)).expect("test terminal initializes");
        terminal.draw(|frame| render_project_catalog(frame, &mut dialog)).expect("add form renders");
        let text = rendered_text(&terminal);

        assert!(text.contains("Add Four-gang push button"));
        assert!(text.contains("Device ID"));
        assert!(text.contains("Individual address"));
        assert!(text.contains("ta-4"));
        assert!(text.contains("1.1.1"));
        assert!(text.contains("Package files remain untouched"));
    }

    #[test]
    fn the_help_lists_the_keys_by_where_they_act_and_scrolls() {
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("test terminal initializes");
        terminal.draw(|frame| render_help(frame, 0)).expect("the help renders");

        let text = rendered_text(&terminal);

        assert!(text.contains("Everywhere (outside an edit field)"));
        assert!(text.contains("save the project"));

        let lines = crate::help::help_lines().len() as u16;
        terminal.draw(|frame| render_help(frame, lines - 3)).expect("the scrolled help renders");

        assert!(!rendered_text(&terminal).contains("save the project"), "scrolled past the first group");
    }

    #[test]
    fn a_long_reason_wraps_under_its_device() {
        let lines = wrap_indented("Needs: unsupported: the device's association entry size is unknown", "    ", 30);
        assert_eq!(lines, ["    Needs: unsupported: the", "    device's association entry", "    size is unknown",]);
        assert!(lines.iter().all(|line| line.chars().count() <= 30));

        let long = wrap_indented("M-0083_H-302-1_HP-018C-23-81D7", "  ", 14);
        assert_eq!(long, ["  M-0083_H-302", "  -1_HP-018C-2", "  3-81D7"]);
    }

    #[test]
    fn a_topology_form_shows_only_its_shown_fields_and_its_error() {
        let mut form = crate::topology_form::TopologyForm::new_line(1, 2, Default::default());
        let mut terminal = Terminal::new(TestBackend::new(96, 20)).expect("test terminal initializes");
        terminal.draw(|frame| render_topology_form(frame, &form)).expect("the form renders");

        let text = rendered_text(&terminal);
        assert!(text.contains("New line in area 1"));
        assert!(text.contains("Medium  ◂ tp1 ▸"));
        assert!(!text.contains("Domain"), "TP1 has no domain");

        form.focus = 2;
        form.cycle(true);
        form.cycle(true);
        form.error = Some("RF needs its domain address".into());
        terminal.draw(|frame| render_topology_form(frame, &form)).expect("the form renders");

        let text = rendered_text(&terminal);
        assert!(text.contains("Domain"));
        assert!(text.contains("RF needs its domain address"));

        let deletion = crate::app::TopologyDeletion {
            action: zweidraehte_editor::topology::TopologyAction::RemoveArea(2),
            question: "Delete area 2 and its empty lines?".into(),
        };
        terminal.draw(|frame| render_topology_deletion(frame, &deletion)).expect("the question renders");

        let text = rendered_text(&terminal);
        assert!(text.contains("Delete area 2 and its empty lines?"));
        assert!(text.contains("y: Delete | n/Esc: Keep"));
    }

    #[test]
    fn catalog_modal_stays_bounded_on_a_tiny_terminal() {
        let mut dialog = catalog_dialog();
        let mut terminal = Terminal::new(TestBackend::new(20, 6)).expect("test terminal initializes");
        terminal.draw(|frame| render_project_catalog(frame, &mut dialog)).expect("tiny catalog renders");

        assert!(!rendered_text(&terminal).trim().is_empty());
    }

    #[test]
    fn responsive_width_yields_to_the_right_pane_on_small_windows() {
        assert_eq!(responsive_left_width(34, 50, 24, 40), 10);
        assert_eq!(responsive_left_width(34, 0, 24, 40), 0);
    }

    #[test]
    fn scrolling_tracks_selection_after_viewport_changes() {
        let mut offset = 20;
        keep_selection_visible(&mut offset, 30, 5);
        assert_eq!(offset, 26);
        keep_selection_visible(&mut offset, 3, 5);
        assert_eq!(offset, 3);
    }

    #[test]
    fn large_product_pictures_leave_room_for_page_controls() {
        assert_eq!(bounded_picture_height(40, 30, true), 12);
        assert_eq!(bounded_picture_height(40, 10, true), 5);
        assert_eq!(bounded_picture_height(40, 30, false), 12);
        assert_eq!(bounded_picture_height(4, 30, true), 4);
        assert_eq!(fit_picture_cells(60, 30, 60, 10), (20, 10));
    }

    #[test]
    fn truncation_uses_terminal_cells_and_the_full_width() {
        assert_eq!(truncate_string("Größe", 5), "Größe");
        assert_eq!(truncate_string("abcdef", 4), "abc…");
        assert_eq!(UnicodeWidthStr::width(truncate_string("Änderungen", 7).as_str()), 7);
    }

    #[test]
    fn parameter_split_reserves_natural_label_and_value_widths() {
        assert_eq!(parameter_label_width(8, 20, 100), 16);
        assert_eq!(parameter_label_width(48, 30, 100), 52);
        assert_eq!(parameter_label_width(100, 30, 100), 70);
        assert_eq!(parameter_label_width(30, 100, 100), 16);
    }

    #[test]
    fn parameter_labels_preserve_authored_line_breaks() {
        let text = "Temperatursensor ist\r\n(wenn vorhanden)";
        let natural_width = text.lines().map(UnicodeWidthStr::width).max().expect("label has lines")
            + PARAMETER_LABEL_PREFIX_WIDTH
            + PARAMETER_COLUMN_GAP;
        let lines = parameter_label_lines(text, "▸ ", natural_width);

        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].trim_end(), "▸ Temperatursensor ist");
        assert_eq!(lines[1].trim_end(), "  (wenn vorhanden)");
        assert!(lines.iter().all(|line| line.ends_with("  ")));
        assert!(lines.iter().all(|line| UnicodeWidthStr::width(line.as_str()) == natural_width));
        assert!(lines.iter().all(|line| !line.contains('…')));
    }

    #[test]
    fn programming_popup_is_roomy_and_bounded() {
        assert_eq!(programming_popup_area(Rect::new(10, 5, 140, 50)), Rect::new(30, 18, 100, 24));
        assert_eq!(programming_popup_area(Rect::new(3, 7, 40, 12)), Rect::new(5, 8, 36, 10));
        assert_eq!(programming_popup_area(Rect::new(3, 7, 4, 2)), Rect::new(3, 7, 4, 2));
    }

    #[test]
    fn dropdown_clears_symbols_behind_unused_cells() {
        let mut terminal = Terminal::new(TestBackend::new(30, 10)).expect("test terminal initializes");
        terminal
            .draw(|frame| {
                frame.render_widget(Paragraph::new("X".repeat(300)).wrap(Wrap { trim: false }), frame.area());
                render_dropdown_popup(frame, &[(0, "A".into())], 0, 0, "Select");
            })
            .expect("dropdown renders");

        // The one-row list occupies only the left of its inner area. A cell
        // to its right must be blank rather than retaining the editor's X.
        assert_eq!(terminal.backend().buffer().cell((16, 4)).expect("cell is inside the terminal").symbol(), " ");
    }

    #[test]
    fn download_result_wraps_error_chains_and_long_identifiers() {
        let message = "while attempting to compile /devices/a-very-long-device-definition-without-breaks.xml\n\n\
                       Caused by:\n    final failure TAIL";
        let lines = download_result_lines(message, 24, Style::default());
        let text = lines
            .iter()
            .map(|line| line.spans.iter().map(|span| span.content.as_ref()).collect::<String>())
            .collect::<Vec<_>>();

        assert!(lines.len() > 4);
        assert!(text.iter().all(|line| UnicodeWidthStr::width(line.as_str()) <= 24));
        assert!(text.iter().any(String::is_empty), "authored paragraph break is retained");
        assert!(text.iter().any(|line| line == "Caused by:"));
        assert!(text.iter().any(|line| line.starts_with("    final")), "cause indentation is retained");
        assert!(text.last().is_some_and(|line| line.ends_with("TAIL")));
    }

    #[test]
    fn oversized_download_result_can_scroll_to_its_tail() {
        let message = (0..20).map(|row| format!("result row {row:02}")).collect::<Vec<_>>().join("\n");
        let mut terminal = Terminal::new(TestBackend::new(24, 3)).expect("test terminal initializes");
        let mut initial_scroll = (0, 0);
        terminal
            .draw(|frame| {
                initial_scroll = render_operation_result(frame, frame.area(), &message, Style::default(), &[], 0);
            })
            .expect("initial result renders");
        let initial = rendered_text(&terminal);

        assert_eq!(initial_scroll.0, 0);
        assert!(initial_scroll.1 > 0);
        assert!(initial.contains("result row 00"));
        assert!(!initial.contains("result row 19"));

        let mut final_scroll = (0, 0);
        terminal
            .draw(|frame| {
                final_scroll = render_operation_result(frame, frame.area(), &message, Style::default(), &[], u16::MAX);
            })
            .expect("scrolled result renders");
        let tail = rendered_text(&terminal);

        assert_eq!(final_scroll.0, final_scroll.1, "overscroll clamps to the final row");
        assert!(tail.contains("result row 19"));
        assert!(!tail.trim().is_empty(), "overscroll must not leave a blank modal");
    }

    #[test]
    fn programming_status_uses_labels_instead_of_repeated_checkmarks() {
        let line = programming_status_line(
            1,
            Some(DeviceProgrammingStatus {
                individual_address: true,
                application_program: false,
                parameters: true,
                group_communication: false,
                medium_configuration: true,
            }),
        );
        let text: String = line.spans.iter().map(|span| span.content.as_ref()).collect();

        assert_eq!(text, "  Adr  Prg  Par  Grp  Cfg");
        assert_eq!(line.spans[1].style.fg, Some(Color::Green));
        assert_eq!(line.spans[3].style.fg, Some(Color::Gray));
        assert!(line.spans[1].style.add_modifier.contains(Modifier::BOLD));
        assert!(line.spans[3].style.add_modifier.contains(Modifier::DIM));
    }

    #[test]
    fn pending_image_keeps_address_evidence_and_marks_image_columns_unknown() {
        let line = programming_status_line_with_requirements(0, Some(DeviceProgrammingStatus::ALL), true);
        let text: String = line.spans.iter().map(|span| span.content.as_ref()).collect();

        assert_eq!(text, "Adr  Prg?  Par?  Grp?  Cfg?");
        assert_eq!(line.spans[1].style.fg, Some(Color::Green));
    }

    #[test]
    fn unknown_programming_status_is_not_rendered_as_stale() {
        let line = programming_status_line(1, None);
        let text: String = line.spans.iter().map(|span| span.content.as_ref()).collect();

        assert_eq!(text, "  Adr?  Prg?  Par?  Grp?  Cfg?");
        assert!(
            line.spans
                .iter()
                .filter(|span| span.content.contains('?'))
                .all(|span| span.style.fg == Some(Color::Yellow))
        );
    }
}
