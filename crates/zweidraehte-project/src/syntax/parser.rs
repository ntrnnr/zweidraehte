//! Parser from the textual project language into the authored semantic model.
//!
//! The grammar establishes syntax; this lowering pass resolves declarations,
//! rejects duplicate identities, and attaches precise source spans used by
//! validation and editor diagnostics.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;
use std::path::PathBuf;

use pest::Parser as _;
use pest::error::{InputLocation, LineColLocation};
use pest::iterators::Pair;
use pest_derive::Parser;
use thiserror::Error;
use zweidraehte_proto::address::{GroupAddress, IndividualAddress};

use super::{AuthoredArea, AuthoredLabel, AuthoredLine, AuthoredProject, AuthoredSegment};
use crate::model::{
    AttributeKeyword, AttributeSpans, AuthoredGroupRange, BusInterface, Completion, CouplerRoutingPolicy,
    DataSecureMode, DeclarationSpans, DeviceDetails, DomainAddress, ExternalSender, Function, FunctionId,
    FunctionPoint, GroupAddressStyle, GroupRange, InactiveObject, InformationSpans, IpAssignment,
    IpDeviceConfiguration, IpLineConfiguration, IpSecurityIntent, IpServiceSecurity, IpTunnellingUserBinding, Labels,
    Medium, MembershipRole, Net, NetId, NetSecurityPolicy, ObjectFlagOverrides, ObjectMembership, ObjectPriority,
    ObjectTexts, ParamValue, ParameterAssignment, ProductReference, ProjectDevice, ProjectDeviceId, ProjectDeviceRf,
    ProjectInformation, ProjectInstallationId, ProjectObjectConfiguration, ProjectPackageId, SegmentRef, SourceSpan,
    Space, SpaceDetails, SpaceId, SpaceKind, Task, Trade, TradeId,
};

#[derive(Parser)]
#[grammar = "syntax/project.pest"]
struct ProjectParser;

#[derive(Debug, Error, PartialEq, Eq)]
#[error("{message} at {line}:{column}")]
pub struct ParseError {
    pub message: String,
    pub line: usize,
    pub column: usize,
    pub span: SourceSpan,
}

pub(crate) fn parse_project(source: String, project_path: Option<PathBuf>) -> Result<AuthoredProject, ParseError> {
    let mut parsed = ProjectParser::parse(Rule::project, &source).map_err(pest_error)?;
    let project = parsed.next().expect("successful parse yields the project rule");

    let mut group_addresses = BTreeMap::<NetId, GroupAddressDeclaration>::new();
    let mut raw_nets = BTreeMap::<NetId, RawNet>::new();
    let mut all_devices = Vec::new();
    let mut external_senders = BTreeMap::new();
    let mut areas = Vec::new();
    let mut building = Building::default();
    let mut trades = BTreeMap::new();
    let mut information = None;
    let mut group_ranges = BTreeMap::new();
    let mut language = None;
    let mut language_decl_span = None;
    let mut language_value_span = None;

    // A coupler has its KNX/IP side on the line above its own, which the
    // source may declare after it. So the lines are read once for what
    // they say about KNX/IP before any device is.
    let ip_lines = ip_lines(project.clone(), &source)?;

    for declaration in project.into_inner() {
        match declaration.as_rule() {
            Rule::language_decl => {
                let declaration_span = span(&declaration);
                let value = meaningful(declaration).next().expect("grammar supplies language");
                let value_span = span(&value);

                let value = unquote(value, &source)?;
                if value.is_empty() {
                    return Err(error_at(&source, value_span, "language cannot be empty"));
                }

                if language.replace(value).is_some() {
                    return Err(error_at(&source, declaration_span, "a project may only declare one language"));
                }

                language_decl_span = Some(declaration_span);
                language_value_span = Some(value_span);
            }
            Rule::group_range_decl => {
                let declared = parse_group_range(declaration, &source)?;
                let (range, declaration_span) = (declared.range, declared.span);

                if group_ranges.insert(range, declared).is_some() {
                    return Err(error_at(&source, declaration_span, format!("group range {range} is declared twice")));
                }
            }
            Rule::space_decl => parse_space(declaration, None, &mut building, &source)?,
            Rule::trade_decl => parse_trade(declaration, None, &mut trades, &source)?,
            Rule::project_decl => {
                let declaration_span = span(&declaration);
                if information.replace(parse_information(declaration, &source)?).is_some() {
                    return Err(error_at(&source, declaration_span, "a project may only have one `project` block"));
                }
            }
            Rule::ga_decl => {
                let (id, declared) = parse_group_address_declaration(declaration, &source)?;
                let declaration_span = declared.span;

                if group_addresses.insert(id.clone(), declared).is_some() {
                    return Err(error_at(
                        &source,
                        declaration_span,
                        format!("duplicate group address identifier `{id}`"),
                    ));
                }
            }
            Rule::net_decl => {
                let net = parse_net(declaration, &source)?;
                if raw_nets.insert(net.id.clone(), net.clone()).is_some() {
                    return Err(error_at(&source, net.span, format!("duplicate net identifier `{}`", net.id)));
                }
            }
            Rule::area_decl => {
                let parsed = parse_area(declaration, &ip_lines, &source)?;
                all_devices.extend(parsed.devices);
                areas.push(parsed.area);
            }
            Rule::device_decl => all_devices.push(parse_device(declaration, None, &source)?),
            Rule::external_sender_decl => {
                let sender = parse_external_sender(declaration, &source)?;
                if external_senders.insert(sender.id.clone(), sender.clone()).is_some() {
                    return Err(error_at(&source, sender.span, format!("duplicate external sender `{}`", sender.id)));
                }
            }
            Rule::EOI => {}
            rule => unreachable!("grammar yielded unexpected top-level rule {rule:?}"),
        }
    }

    let mut devices = BTreeMap::new();
    for device in all_devices {
        if devices.contains_key(&device.id) {
            let message = format!("duplicate device identifier `{}`", device.id);
            return Err(error_at(&source, device.span, message));
        }
        devices.insert(device.id.clone(), device);
    }

    let mut nets = BTreeMap::new();
    for (id, raw) in raw_nets {
        let Some(declared) = group_addresses.remove(&id) else {
            return Err(error_at(&source, raw.span, format!("net `{id}` has no matching `ga` declaration")));
        };

        nets.insert(id.clone(), Net {
            id,
            labels: raw.labels,
            address: declared.address,
            dpt: raw.dpt,
            central: raw.central,
            unfiltered: raw.unfiltered,
            id_span: raw.id_span,
            dpt_span: raw.dpt_span,
            security: raw.security,
            security_span: raw.security_span,
            attributes: raw.attributes,
            address_decl_span: declared.span,
            address_span: declared.address_span,
            span: raw.span,
        });
    }

    if let Some((id, declared)) = group_addresses.into_iter().next() {
        return Err(error_at(
            &source,
            declared.span,
            format!("group address `{id}` has no matching `net` declaration"),
        ));
    }

    let (information, information_spans) = information.unzip();

    Ok(AuthoredProject {
        source,
        project_path,
        language,
        language_decl_span,
        language_value_span,
        nets,
        devices,
        external_senders,
        spaces: building.spaces,
        functions: building.functions,
        trades,
        information: information.unwrap_or_default(),
        information_spans,
        group_ranges,
        areas,
    })
}

#[derive(Debug, Clone)]
struct RawNet {
    id: NetId,
    labels: Labels,
    dpt: Option<String>,
    central: bool,
    unfiltered: bool,
    id_span: SourceSpan,
    dpt_span: Option<SourceSpan>,
    security: NetSecurityPolicy,
    security_span: SourceSpan,
    attributes: AttributeSpans,
    span: SourceSpan,
}

/// One `ga` declaration: the address of the net it names.
struct GroupAddressDeclaration {
    address: GroupAddress,
    address_span: SourceSpan,
    span: SourceSpan,
}

fn parse_group_address_declaration(
    pair: Pair<'_, Rule>,
    source: &str,
) -> Result<(NetId, GroupAddressDeclaration), ParseError> {
    let declaration_span = span(&pair);
    let mut fields = meaningful(pair);
    let id = NetId::new(required_text(fields.next(), Rule::identifier))
        .expect("the grammar's identifier rule is the net-id rule");
    let address = fields.next().expect("grammar supplies group address");
    let address_span = span(&address);
    let address = parse_group_address(address, source)?;

    Ok((id, GroupAddressDeclaration { address, address_span, span: declaration_span }))
}

fn parse_net(pair: Pair<'_, Rule>, source: &str) -> Result<RawNet, ParseError> {
    let declaration_span = span(&pair);
    let mut fields = meaningful(pair).peekable();
    let id_pair = fields.next().expect("grammar supplies the net's identifier");
    let id_span = span(&id_pair);
    let id = NetId::new(id_pair.as_str()).expect("the grammar's identifier rule is the net-id rule");

    let dpt_pair = fields.next_if(|field| field.as_rule() == Rule::dpt);
    let dpt_span = dpt_pair.as_ref().map(span);
    let dpt = dpt_pair.map(|pair| canonical_dpt(pair.as_str(), span(&pair), source)).transpose()?;

    let mut body = Attributes::default();
    let security = loop {
        let field = fields.next().expect("the grammar ends a net with its security declaration");
        body.saw(&field);

        if field.as_rule() == Rule::security_decl {
            break field;
        }

        body.take(field, declaration_span, source)?;
    };

    let policy_pair = meaningful(security).next().expect("grammar supplies security policy");
    let security_span = span(&policy_pair);
    let security = match policy_pair.as_str() {
        "plain" => NetSecurityPolicy::Plain,
        "automatic" => NetSecurityPolicy::Automatic,
        "authentication" => NetSecurityPolicy::Authentication,
        "authentication_confidentiality" => NetSecurityPolicy::AuthenticationConfidentiality,
        other => return Err(error_at(source, span(&policy_pair), format!("unknown security policy `{other}`"))),
    };
    let (central, unfiltered) = (body.is_on(AttributeKeyword::Central), body.is_on(AttributeKeyword::Unfiltered));
    let Attributes { labels, spans: attributes, .. } = body;

    Ok(RawNet {
        id,
        labels,
        dpt,
        central,
        unfiltered,
        id_span,
        dpt_span,
        security,
        security_span,
        attributes,
        span: declaration_span,
    })
}

// ================================================================================
// Attributes
// ================================================================================

/// The attributes of a declaration, collected as its body is read. Each may
/// stand anywhere the grammar allows it, once.
#[derive(Default)]
struct Attributes {
    labels: Labels,
    location: Option<SpaceId>,
    default_line: Option<(u8, u8)>,
    group_address_style: GroupAddressStyle,
    dpt: Option<String>,
    /// The texts that are no labels.
    texts: BTreeMap<AttributeKeyword, String>,
    /// The switches that are on.
    switches: BTreeSet<AttributeKeyword>,
    spans: AttributeSpans,
}

impl Attributes {
    /// Note `item` as the first of the body, where it is.
    fn saw(&mut self, item: &Pair<'_, Rule>) {
        self.spans.first_item.get_or_insert(span(item));
    }

    fn is_on(&self, keyword: AttributeKeyword) -> bool {
        self.switches.contains(&keyword)
    }

    /// Take the text of an attribute that is no label.
    fn text(&mut self, keyword: AttributeKeyword) -> Option<String> {
        self.texts.remove(&keyword)
    }

    /// Record `item`, which declares one of the attributes.
    fn take(&mut self, item: Pair<'_, Rule>, enclosing: SourceSpan, source: &str) -> Result<(), ParseError> {
        let keyword = attribute_keyword(item.as_rule());
        let declaration = span(&item);
        let value = meaningful(item).next().expect("grammar supplies a value");
        let spans = DeclarationSpans { declaration, value: span(&value) };

        match keyword {
            AttributeKeyword::Name => self.labels.name = Some(unquote(value, source)?),
            AttributeKeyword::Description => self.labels.description = Some(unquote(value, source)?),
            AttributeKeyword::Comment => self.labels.comment = Some(unquote(value, source)?),
            AttributeKeyword::Completion => {
                self.labels.completion = parse_word(&value, "completion", Completion::ALL, Completion::as_str, source)?;
            }
            AttributeKeyword::GroupAddressStyle => {
                let (all, as_str) = (GroupAddressStyle::ALL, GroupAddressStyle::as_str);
                self.group_address_style = parse_word(&value, "group address style", all, as_str, source)?;
            }
            AttributeKeyword::Location => {
                self.location =
                    Some(SpaceId::new(value.as_str()).expect("the grammar's identifier rule is the space-id rule"));
            }
            AttributeKeyword::DefaultLine => {
                let number = |text: &str| text.parse::<u8>().ok().filter(|number| *number <= 15);
                let line = value.as_str().split_once('.').and_then(|(area, line)| number(area).zip(number(line)));

                self.default_line =
                    Some(line.ok_or_else(|| error_at(source, spans.value, "area and line numbers are 0..15"))?);
            }
            AttributeKeyword::DataType => self.dpt = Some(canonical_dpt(value.as_str(), spans.value, source)?),
            AttributeKeyword::Broken | AttributeKeyword::Central | AttributeKeyword::Unfiltered => {
                if parse_switch(&value, keyword.as_str(), source)? {
                    self.switches.insert(keyword);
                }
            }
            AttributeKeyword::Number
            | AttributeKeyword::Contract
            | AttributeKeyword::Usage
            | AttributeKeyword::InstallationHints
            | AttributeKeyword::Start
            | AttributeKeyword::End
            | AttributeKeyword::FunctionText
            | AttributeKeyword::Role => {
                self.texts.insert(keyword, unquote(value, source)?);
            }
        }

        if self.spans.declared.insert(keyword, spans).is_some() {
            let message = format!("a declaration may only have one `{}`", keyword.as_str());
            return Err(error_at(source, enclosing, message));
        }

        Ok(())
    }
}

fn attribute_keyword(rule: Rule) -> AttributeKeyword {
    match rule {
        Rule::name_decl => AttributeKeyword::Name,
        Rule::number_decl => AttributeKeyword::Number,
        Rule::contract_decl => AttributeKeyword::Contract,
        Rule::description_decl => AttributeKeyword::Description,
        Rule::comment_decl => AttributeKeyword::Comment,
        Rule::completion_decl => AttributeKeyword::Completion,
        Rule::location_decl => AttributeKeyword::Location,
        Rule::usage_decl => AttributeKeyword::Usage,
        Rule::default_line_decl => AttributeKeyword::DefaultLine,
        Rule::installation_hints_decl => AttributeKeyword::InstallationHints,
        Rule::broken_decl => AttributeKeyword::Broken,
        Rule::central_decl => AttributeKeyword::Central,
        Rule::unfiltered_decl => AttributeKeyword::Unfiltered,
        Rule::start_decl => AttributeKeyword::Start,
        Rule::end_decl => AttributeKeyword::End,
        Rule::group_address_style_decl => AttributeKeyword::GroupAddressStyle,
        Rule::function_text_decl => AttributeKeyword::FunctionText,
        Rule::data_type_decl => AttributeKeyword::DataType,
        Rule::role_decl => AttributeKeyword::Role,
        rule => unreachable!("the caller passes attributes only, not {rule:?}"),
    }
}

/// Read `value` as one of the words in `all`. `what` is what they are called.
fn parse_word<T: Copy>(
    value: &Pair<'_, Rule>,
    what: &str,
    all: &[T],
    as_str: fn(T) -> &'static str,
    source: &str,
) -> Result<T, ParseError> {
    all.iter().copied().find(|word| as_str(*word) == value.as_str()).ok_or_else(|| {
        let known = all.iter().map(|word| format!("`{}`", as_str(*word))).collect::<Vec<_>>().join(", ");
        error_at(source, span(value), format!("unknown {what} `{}`; expected {known}", value.as_str()))
    })
}

// ================================================================================
// The project, its building, its trades and its group ranges
// ================================================================================

/// The spaces of the building and their functions. Both are flat: an
/// identifier is unique in the whole building, not within its parent, so that a
/// device can name its place without a path.
#[derive(Default)]
struct Building {
    spaces: BTreeMap<SpaceId, Space>,
    functions: BTreeMap<FunctionId, Function>,
}

/// Read a space, with its functions and the spaces in it, into `building`.
fn parse_space(
    pair: Pair<'_, Rule>,
    parent: Option<&SpaceId>,
    building: &mut Building,
    source: &str,
) -> Result<(), ParseError> {
    let space_span = span(&pair);
    let mut fields = meaningful(pair);

    let kind_pair = fields.next().expect("grammar supplies the kind of space");
    let kind_span = span(&kind_pair);
    let kind = parse_word(&kind_pair, "kind of space", SpaceKind::ALL, SpaceKind::as_str, source)?;

    let id = SpaceId::new(required_text(fields.next(), Rule::identifier))
        .expect("the grammar's identifier rule is the space-id rule");

    let mut body = Attributes::default();
    for item in fields {
        body.saw(&item);

        match item.as_rule() {
            Rule::space_decl => parse_space(item, Some(&id), building, source)?,
            Rule::function_decl => {
                let function = parse_function(item, &id, source)?;
                let (function_id, function_span) = (function.id.clone(), function.span);

                if building.functions.insert(function_id.clone(), function).is_some() {
                    let message = format!("duplicate function identifier `{function_id}`");
                    return Err(error_at(source, function_span, message));
                }
            }
            _ => body.take(item, space_span, source)?,
        }
    }

    let details = SpaceDetails {
        number: body.text(AttributeKeyword::Number),
        usage: body.text(AttributeKeyword::Usage),
        default_line: body.default_line,
    };
    let space = Space {
        id: id.clone(),
        kind,
        labels: body.labels,
        details,
        parent: parent.cloned(),
        kind_span,
        attributes: body.spans,
        span: space_span,
    };
    if building.spaces.insert(id.clone(), space).is_some() {
        return Err(error_at(source, space_span, format!("duplicate space identifier `{id}`")));
    }

    Ok(())
}

fn parse_function(pair: Pair<'_, Rule>, space: &SpaceId, source: &str) -> Result<Function, ParseError> {
    let function_span = span(&pair);
    let mut fields = meaningful(pair);
    let kind_pair = fields.next().expect("grammar supplies the type of the function");
    let id = FunctionId::new(required_text(fields.next(), Rule::identifier))
        .expect("the grammar's identifier rule is the function-id rule");

    let mut body = Attributes::default();
    let (mut points, mut point_spans) = (Vec::new(), Vec::new());
    for item in fields {
        body.saw(&item);

        if item.as_rule() != Rule::point_decl {
            body.take(item, function_span, source)?;
            continue;
        }

        let point_span = span(&item);
        let mut fields = meaningful(item);
        let net = NetId::new(required_text(fields.next(), Rule::identifier))
            .expect("the grammar's identifier rule is the net-id rule");
        let mut says = Attributes::default();
        for item in fields.next().into_iter().flat_map(meaningful) {
            says.take(item, point_span, source)?;
        }

        let role = says.text(AttributeKeyword::Role);
        points.push(FunctionPoint { net, role, name: says.labels.name });
        point_spans.push(point_span);
    }

    Ok(Function {
        id,
        kind: kind_pair.as_str().to_owned(),
        number: body.text(AttributeKeyword::Number),
        labels: body.labels,
        space: space.clone(),
        points,
        point_spans,
        kind_span: span(&kind_pair),
        attributes: body.spans,
        span: function_span,
    })
}

/// Read a trade and the trades in it into `trades`, which is flat for the same
/// reason as [`Building`].
fn parse_trade(
    pair: Pair<'_, Rule>,
    parent: Option<&TradeId>,
    trades: &mut BTreeMap<TradeId, Trade>,
    source: &str,
) -> Result<(), ParseError> {
    let trade_span = span(&pair);
    let mut fields = meaningful(pair);
    let id = TradeId::new(required_text(fields.next(), Rule::identifier))
        .expect("the grammar's identifier rule is the trade-id rule");

    let mut body = Attributes::default();
    for item in fields {
        body.saw(&item);

        match item.as_rule() {
            Rule::trade_decl => parse_trade(item, Some(&id), trades, source)?,
            _ => body.take(item, trade_span, source)?,
        }
    }

    let trade = Trade {
        id: id.clone(),
        number: body.text(AttributeKeyword::Number),
        labels: body.labels,
        parent: parent.cloned(),
        attributes: body.spans,
        span: trade_span,
    };
    if trades.insert(id.clone(), trade).is_some() {
        return Err(error_at(source, trade_span, format!("duplicate trade identifier `{id}`")));
    }

    Ok(())
}

fn parse_information(pair: Pair<'_, Rule>, source: &str) -> Result<(ProjectInformation, InformationSpans), ParseError> {
    let block_span = span(&pair);
    let mut body = Attributes::default();
    let (mut tasks, mut task_spans) = (Vec::new(), Vec::new());

    for item in meaningful(pair) {
        body.saw(&item);

        if item.as_rule() != Rule::todo_decl {
            body.take(item, block_span, source)?;
            continue;
        }

        task_spans.push(span(&item));
        let mut fields = meaningful(item);
        let state = fields.next().expect("grammar supplies the state of a task");
        let is_done = parse_word(&state, "state of a task", &[false, true], task_state, source)?;
        let text = unquote(fields.next().expect("grammar supplies the text of a task"), source)?;
        let about = fields.next().map(|about| unquote(about, source)).transpose()?;
        tasks.push(Task { text, is_done, about });
    }

    let information = ProjectInformation {
        number: body.text(AttributeKeyword::Number),
        contract: body.text(AttributeKeyword::Contract),
        start: body.text(AttributeKeyword::Start),
        end: body.text(AttributeKeyword::End),
        group_address_style: body.group_address_style,
        labels: body.labels,
        tasks,
    };

    Ok((information, InformationSpans { attributes: body.spans, tasks: task_spans, span: block_span }))
}

/// The word for a task that is done, or is not.
pub(super) fn task_state(is_done: bool) -> &'static str {
    if is_done { "done" } else { "open" }
}

/// The value of the declaration `keyword`, which is on or off.
fn parse_switch(value: &Pair<'_, Rule>, keyword: &str, source: &str) -> Result<bool, ParseError> {
    match value.as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => {
            let message = format!("unknown {keyword} value `{other}`; expected `true` or `false`");
            Err(error_at(source, span(value), message))
        }
    }
}

fn parse_group_range(pair: Pair<'_, Rule>, source: &str) -> Result<AuthoredGroupRange, ParseError> {
    let declaration_span = span(&pair);
    let mut fields = meaningful(pair).peekable();
    let range_pair = fields.next().expect("grammar supplies a group range");
    let name_pair = fields.next_if(|field| field.as_rule() == Rule::quoted_string);

    let number = |text: &str| text.parse::<u8>().ok();
    let range = match range_pair.as_str().split_once('/') {
        Some((main, middle)) => {
            number(main).zip(number(middle)).and_then(|(main, middle)| GroupRange::new(main, Some(middle)))
        }
        None => number(range_pair.as_str()).and_then(|main| GroupRange::new(main, None)),
    }
    .ok_or_else(|| {
        error_at(source, span(&range_pair), "a group range is a main group 0..31, or main/middle with middle 0..7")
    })?;

    let name_span = name_pair.as_ref().map(span);
    let name = name_pair.map(|name| unquote(name, source)).transpose()?;

    let mut attributes = Attributes::default();
    let body = fields.next();
    let body_span = body.as_ref().map(span);
    for item in body.into_iter().flat_map(meaningful) {
        attributes.saw(&item);
        attributes.take(item, declaration_span, source)?;
    }

    Ok(AuthoredGroupRange {
        range,
        name,
        unfiltered: attributes.is_on(AttributeKeyword::Unfiltered),
        description: attributes.labels.description,
        comment: attributes.labels.comment,
        range_span: span(&range_pair),
        name_span,
        body_span,
        attributes: attributes.spans,
        span: declaration_span,
    })
}

struct ParsedArea {
    area: AuthoredArea,
    devices: Vec<ProjectDevice>,
}

struct ParsedLine {
    line: AuthoredLine,
    devices: Vec<ProjectDevice>,
}

fn parse_area(pair: Pair<'_, Rule>, ip_lines: &IpLines, source: &str) -> Result<ParsedArea, ParseError> {
    let area_span = span(&pair);
    let mut fields = meaningful(pair).peekable();
    let area_pair = fields.next().expect("grammar supplies area number");
    let area = bounded_u8(&area_pair, 15, "area must be 0..15", source)?;
    let label = label(&area_pair, fields.next().expect("grammar supplies area name"), source)?;
    let notes = parse_notes(&mut fields, area_span, source)?;

    let mut devices = Vec::new();
    let mut lines = Vec::new();

    for line in fields {
        let parsed = parse_line(line, area, ip_lines, source)?;
        devices.extend(parsed.devices);
        lines.push(parsed.line);
    }

    let area =
        AuthoredArea { number: area, label, labels: notes.labels, attributes: notes.spans, span: area_span, lines };

    Ok(ParsedArea { area, devices })
}

/// Read what an area, line or segment says of itself, which the grammar has at
/// the head of its body.
fn parse_notes<'a>(
    fields: &mut std::iter::Peekable<impl Iterator<Item = Pair<'a, Rule>>>,
    container: SourceSpan,
    source: &str,
) -> Result<Attributes, ParseError> {
    let mut notes = Attributes::default();
    if let Some(first) = fields.peek() {
        notes.saw(first);
    }
    while let Some(item) = fields
        .next_if(|item| matches!(item.as_rule(), Rule::description_decl | Rule::comment_decl | Rule::completion_decl))
    {
        notes.take(item, container, source)?;
    }

    Ok(notes)
}

/// The number and name of an area, line or segment declaration.
fn label(number: &Pair<'_, Rule>, name: Pair<'_, Rule>, source: &str) -> Result<AuthoredLabel, ParseError> {
    let name_span = span(&name);
    let name = match name.as_rule() {
        Rule::quoted_string => unquote(name, source)?,
        _ => name.as_str().to_owned(),
    };

    Ok(AuthoredLabel { number_span: span(number), name, name_span })
}

// ================================================================================
// Lines and their KNX/IP side
// ================================================================================

/// What a line says about itself before its devices: its medium, its
/// domain, and the values every device on a KNX/IP line shares.
struct LineHeader {
    /// From `medium` to the end of the last header value.
    span: SourceSpan,
    medium: Medium,
    domain: Option<DomainAddress>,
    domain_span: Option<SourceSpan>,
    project_installation_id: Option<ProjectInstallationId>,
    multicast_latency_tolerance_ms: Option<u16>,
    sync_latency_fraction: Option<u8>,
    routing: Option<IpServiceSecurity>,
}

impl LineHeader {
    /// The values a device takes from this line for its KNX/IP side, once
    /// the line names its project and installation.
    fn ip(&self) -> Option<IpLineConfiguration> {
        self.project_installation_id.map(|project_installation_id| IpLineConfiguration {
            project_installation_id,
            multicast_latency_tolerance_ms: self.multicast_latency_tolerance_ms,
            sync_latency_fraction: self.sync_latency_fraction,
            routing: self.routing,
        })
    }
}

/// Read a line's header from `fields`, which stand behind the line's name.
/// The grammar puts the header before the first device or segment, so it
/// ends at the first field that is neither.
fn parse_line_header<'a>(
    fields: &mut std::iter::Peekable<impl Iterator<Item = Pair<'a, Rule>>>,
    line_span: SourceSpan,
    source: &str,
) -> Result<LineHeader, ParseError> {
    let medium_pair = fields.next().expect("grammar supplies medium");
    let medium_span = span(&medium_pair);
    let medium = parse_medium(medium_pair, source)?;
    let mut header = LineHeader {
        span: medium_span,
        medium,
        domain: None,
        domain_span: None,
        project_installation_id: None,
        multicast_latency_tolerance_ms: None,
        sync_latency_fraction: None,
        routing: None,
    };

    while let Some(field) = fields.next_if(|field| {
        matches!(
            field.as_rule(),
            Rule::domain_decl
                | Rule::project_installation_id_decl
                | Rule::multicast_latency_tolerance_decl
                | Rule::sync_latency_fraction_decl
                | Rule::ip_routing_decl
        )
    }) {
        header.span.end = span(&field).end;

        match field.as_rule() {
            Rule::domain_decl => {
                let value = meaningful(field).next().expect("grammar supplies domain address");
                let value_span = span(&value);
                let value = unquote(value, source)?;
                header.domain = Some(
                    DomainAddress::parse(medium, &value).map_err(|message| error_at(source, value_span, message))?,
                );
                header.domain_span = Some(value_span);
            }
            Rule::project_installation_id_decl => {
                let mut values = meaningful(field);
                let project = values.next().expect("grammar supplies project ID");
                let installation = values.next().expect("grammar supplies installation ID");
                let project = u16::try_from(parse_u64(&project, source)?)
                    .map_err(|_| error_at(source, span(&project), "project ID exceeds 4095"))?;
                let installation = u8::try_from(parse_u64(&installation, source)?)
                    .map_err(|_| error_at(source, span(&installation), "installation ID exceeds 15"))?;

                let value = ProjectInstallationId::new(project, installation).ok_or_else(|| {
                    error_at(
                        source,
                        line_span,
                        "project_installation_id must be project 0..4095 and installation 0..15",
                    )
                })?;
                if header.project_installation_id.replace(value).is_some() {
                    return Err(error_at(source, line_span, "a line may declare project_installation_id only once"));
                }
            }
            Rule::multicast_latency_tolerance_decl => {
                let value = meaningful(field).next().expect("grammar supplies multicast latency");

                let value = u16::try_from(parse_u64(&value, source)?)
                    .map_err(|_| error_at(source, span(&value), "multicast latency exceeds 65535 ms"))?;
                if header.multicast_latency_tolerance_ms.replace(value).is_some() {
                    return Err(error_at(source, line_span, "a line may declare multicast latency only once"));
                }
            }
            Rule::sync_latency_fraction_decl => {
                let value = meaningful(field).next().expect("grammar supplies sync latency fraction");

                let value = u8::try_from(parse_u64(&value, source)?)
                    .map_err(|_| error_at(source, span(&value), "sync latency fraction exceeds 255"))?;
                if header.sync_latency_fraction.replace(value).is_some() {
                    return Err(error_at(source, line_span, "a line may declare sync latency fraction only once"));
                }
            }
            // The grammar allows the declaration once, after the timing.
            Rule::ip_routing_decl => header.routing = Some(parse_ip_service_security(field, source, "ip_routing")?),
            rule => unreachable!("the header fields were matched above, not {rule:?}"),
        }
    }

    Ok(header)
}

/// The KNX/IP lines of a project by area and line, each with the values it
/// declares. A KNX/IP line without `project_installation_id` is in it with
/// none: it is a KNX/IP side all the same, and validation reports it.
type IpLines = BTreeMap<(u8, u8), Option<IpLineConfiguration>>;

/// Read every line's header for the KNX/IP lines among them.
fn ip_lines(project: Pair<'_, Rule>, source: &str) -> Result<IpLines, ParseError> {
    let mut lines = IpLines::new();
    for area in project.into_inner().filter(|declaration| declaration.as_rule() == Rule::area_decl) {
        let area_span = span(&area);
        let mut fields = meaningful(area).peekable();
        let area_pair = fields.next().expect("grammar supplies area number");
        let area = bounded_u8(&area_pair, 15, "area must be 0..15", source)?;
        let _area_name = fields.next().expect("grammar supplies area name");
        parse_notes(&mut fields, area_span, source)?;

        for line in fields {
            let line_span = span(&line);
            let mut fields = meaningful(line).peekable();
            let line_pair = fields.next().expect("grammar supplies line number");
            let line = bounded_u8(&line_pair, 15, "line must be 0..15", source)?;
            let _line_name = fields.next().expect("grammar supplies line name");
            parse_notes(&mut fields, line_span, source)?;
            let header = parse_line_header(&mut fields, line_span, source)?;

            if header.medium == Medium::Ip {
                lines.insert((area, line), header.ip());
            }
        }
    }

    Ok(lines)
}

/// Where a device can have a KNX/IP side, as far as its place in the
/// topology says.
#[derive(Clone, Copy)]
struct IpSides {
    /// The values of the device's own line, where that is a KNX/IP line
    /// that declares them.
    own: Option<IpLineConfiguration>,
    /// The line above the device's, where that one is KNX/IP; `Some(None)`
    /// where it declares no values. The coupler of the device's line has
    /// its KNX/IP side there: a KNXnet/IP router sits on the line it
    /// serves and is a KNX/IP device of the line above.
    above: Option<Option<IpLineConfiguration>>,
}

impl IpSides {
    /// A sub-segment is behind a segment coupler and next to no KNX/IP line.
    const NONE: Self = Self { own: None, above: None };
}

fn parse_line(pair: Pair<'_, Rule>, area: u8, ip_lines: &IpLines, source: &str) -> Result<ParsedLine, ParseError> {
    let line_span = span(&pair);
    let mut fields = meaningful(pair).peekable();
    let line_pair = fields.next().expect("grammar supplies line number");
    let line = bounded_u8(&line_pair, 15, "line must be 0..15", source)?;
    let line_label = label(&line_pair, fields.next().expect("grammar supplies line name"), source)?;
    let notes = parse_notes(&mut fields, line_span, source)?;

    let header = parse_line_header(&mut fields, line_span, source)?;
    let medium = header.medium;

    // The line above: an area's main line above its lines, the backbone
    // above a main line, nothing above the backbone.
    let above = match (area, line) {
        (0, 0) => None,
        (_, 0) => Some((0, 0)),
        (area, _) => Some((area, 0)),
    };

    let ip_sides = IpSides { own: header.ip(), above: above.and_then(|above| ip_lines.get(&above).copied()) };

    let on_line = ParsedPlace { at: SegmentRef::main(area, line), medium, ip_sides };
    let mut devices = Vec::new();
    let mut segments = Vec::new();

    for field in fields {
        match field.as_rule() {
            Rule::device_decl => devices.push(parse_device(field, Some(on_line), source)?),
            Rule::segment_decl => {
                let (segment, segment_devices) = parse_segment(field, area, line, source)?;
                segments.push(segment);
                devices.extend(segment_devices);
            }
            rule => unreachable!("grammar yielded unexpected line rule {rule:?}"),
        }
    }

    let any_ip_field = header.project_installation_id.is_some()
        || header.multicast_latency_tolerance_ms.is_some()
        || header.sync_latency_fraction.is_some()
        || header.routing.is_some();

    let ip = match medium {
        Medium::Ip => header.ip(),
        _ if any_ip_field => {
            return Err(error_at(source, line_span, "only an IP line may declare IP installation values"));
        }
        _ => None,
    };

    Ok(ParsedLine {
        line: AuthoredLine {
            number: line,
            label: line_label,
            labels: notes.labels,
            attributes: notes.spans,
            medium,
            domain: header.domain,
            domain_span: header.domain_span,
            ip,
            header_span: header.span,
            segments,
            span: line_span,
        },
        devices,
    })
}

fn parse_medium(declaration: Pair<'_, Rule>, source: &str) -> Result<Medium, ParseError> {
    let medium_pair = meaningful(declaration).next().expect("grammar supplies medium value");
    Ok(match medium_pair.as_str() {
        "tp1" => Medium::Tp1,
        "pl110" => Medium::Pl110,
        "rf" => Medium::Rf,
        "ip" => Medium::Ip,
        other => return Err(error_at(source, span(&medium_pair), format!("unknown medium `{other}`"))),
    })
}

/// A sub-segment: its medium and domain, its coupler, which is a device
/// declaration on the segment, and its other devices.
fn parse_segment(
    pair: Pair<'_, Rule>,
    area: u8,
    line: u8,
    source: &str,
) -> Result<(AuthoredSegment, Vec<ProjectDevice>), ParseError> {
    let segment_span = span(&pair);
    let mut fields = meaningful(pair).peekable();
    let number_pair = fields.next().expect("grammar supplies segment number");

    let number = bounded_u8(&number_pair, 255, "segment must be 1..255", source)?;
    if number == 0 {
        return Err(error_at(source, span(&number_pair), "segment 0 is the line itself; sub-segments count from 1"));
    }

    let segment_label = label(&number_pair, fields.next().expect("grammar supplies segment name"), source)?;
    let notes = parse_notes(&mut fields, segment_span, source)?;
    let medium_pair = fields.next().expect("grammar supplies medium");
    let mut header_span = span(&medium_pair);
    let medium = parse_medium(medium_pair, source)?;
    let mut domain = None;
    let mut domain_span = None;
    let mut coupler = None;

    let on_segment = ParsedPlace { at: SegmentRef { area, line, segment: number }, medium, ip_sides: IpSides::NONE };
    let mut devices = Vec::new();
    for field in fields {
        match field.as_rule() {
            Rule::domain_decl => {
                header_span.end = span(&field).end;

                let value = meaningful(field).next().expect("grammar supplies domain address");
                let value_span = span(&value);
                let value = unquote(value, source)?;
                domain = Some(
                    DomainAddress::parse(medium, &value).map_err(|message| error_at(source, value_span, message))?,
                );
                domain_span = Some(value_span);
            }
            Rule::coupler_decl => {
                let device = parse_device(field, Some(on_segment), source)?;
                coupler = Some(device.id.clone());
                devices.push(device);
            }
            Rule::device_decl => devices.push(parse_device(field, Some(on_segment), source)?),
            rule => unreachable!("grammar yielded unexpected segment rule {rule:?}"),
        }
    }

    let coupler = coupler.expect("grammar requires the segment's coupler");

    Ok((
        AuthoredSegment {
            number,
            label: segment_label,
            labels: notes.labels,
            attributes: notes.spans,
            medium,
            domain,
            domain_span,
            header_span,
            coupler,
            span: segment_span,
        },
        devices,
    ))
}

/// The segment around a device declaration.
#[derive(Clone, Copy)]
struct ParsedPlace {
    at: SegmentRef,
    medium: Medium,
    ip_sides: IpSides,
}

/// `place` is `None` for a device that is declared outside every area.
fn parse_device(pair: Pair<'_, Rule>, place: Option<ParsedPlace>, source: &str) -> Result<ProjectDevice, ParseError> {
    let device_span = span(&pair);
    let mut fields = meaningful(pair);
    let id = ProjectDeviceId::new(required_text(fields.next(), Rule::identifier))
        .expect("the grammar's identifier rule is the device-id rule");
    let mut package = None;
    let mut catalog_item = None;
    let mut active = None;
    let mut address = None;
    let mut address_decl_span = None;
    let mut catalog_item_decl_span = None;
    let mut routing = None;
    let mut ip_assignment = None;
    let mut ip_address = None;
    let mut subnet_mask = None;
    let mut default_gateway = None;
    let mut multicast_ttl = None;
    let mut friendly_name = None;

    let mut additional_individual_addresses = Vec::new();
    let mut additional_address_spans = Vec::new();
    let mut ip_device_management = None;
    let mut ip_tunnelling = None;

    let mut ip_password_users = Vec::new();
    let mut ip_tunnelling_users = Vec::new();
    let mut serial = None;
    let mut serial_decl_span = None;
    let mut serial_value_span = None;
    let mut max_apdu = None;
    let mut data_secure = None;
    let mut rf_retransmitter = None;
    let mut rf_slow_resender = None;

    let mut rf_ack_slots = BTreeMap::new();
    let mut rf_ack_slots_span = None;

    let mut parameters = Vec::new();
    let mut inactive_parameters = Vec::new();
    let mut objects = BTreeMap::new();
    let mut inactive_objects = BTreeMap::new();
    let mut body = Attributes::default();
    let mut details = DeviceDetails::default();
    let mut trade_spans = Vec::new();
    let mut interface_net_spans = Vec::new();

    for item in fields {
        body.saw(&item);

        match item.as_rule() {
            Rule::name_decl
            | Rule::description_decl
            | Rule::comment_decl
            | Rule::completion_decl
            | Rule::location_decl
            | Rule::installation_hints_decl
            | Rule::broken_decl => body.take(item, device_span, source)?,
            Rule::device_trade_decl => {
                let declaration = span(&item);
                let value = meaningful(item).next().expect("grammar supplies a trade");
                let trade = TradeId::new(value.as_str()).expect("the grammar's identifier rule is the trade-id rule");

                if details.trades.contains(&trade) {
                    return Err(error_at(source, declaration, format!("the device is in trade `{trade}` already")));
                }

                details.trades.push(trade);
                trade_spans.push(declaration);
            }
            Rule::bus_interface_decl => {
                let interface_span = span(&item);
                let (number, interface) = parse_bus_interface(item, &mut interface_net_spans, source)?;

                if details.interfaces.insert(number, interface).is_some() {
                    let message = format!("the device declares its interface {number} twice");
                    return Err(error_at(source, interface_span, message));
                }
            }
            Rule::product_decl => {
                let value = meaningful(item).next().expect("grammar supplies package ID");
                let value_span = span(&value);
                let value = unquote(value, source)?;

                let parsed = value
                    .parse::<ProjectPackageId>()
                    .map_err(|error| error_at(source, value_span, error.to_string()))?;
                if package.replace(parsed).is_some() {
                    return Err(error_at(source, device_span, "a device may only declare one product"));
                }
            }
            Rule::catalog_item_decl => {
                catalog_item_decl_span = Some(span(&item));
                let value = meaningful(item).next().expect("grammar supplies CatalogItem ID");
                let value_span = span(&value);

                let value = unquote(value, source)?;
                if value.is_empty() {
                    return Err(error_at(source, value_span, "CatalogItem ID cannot be empty"));
                }

                if catalog_item.replace(value).is_some() {
                    return Err(error_at(source, device_span, "a device may only declare one catalog_item"));
                }
            }
            Rule::active_decl => {
                let value = meaningful(item).next().expect("grammar supplies active state");

                let parsed = match value.as_str() {
                    "true" => true,
                    "false" => false,
                    other => {
                        return Err(error_at(
                            source,
                            span(&value),
                            format!("unknown active state `{other}`; expected `true` or `false`"),
                        ));
                    }
                };
                if active.replace(parsed).is_some() {
                    return Err(error_at(source, device_span, "a device may only declare one active state"));
                }
            }
            Rule::address_decl => {
                let declaration_span = span(&item);

                let value = meaningful(item).next().expect("grammar supplies address");
                if address.replace(parse_individual_address(value, source)?).is_some() {
                    return Err(error_at(source, device_span, "a device may only declare one address"));
                }

                address_decl_span = Some(declaration_span);
            }
            Rule::routing_decl => {
                let value = meaningful(item).next().expect("grammar supplies routing policy");

                let parsed = match value.as_str() {
                    "filter" => CouplerRoutingPolicy::Filter,
                    "route_all" => CouplerRoutingPolicy::RouteAll,
                    "block_all" => CouplerRoutingPolicy::BlockAll,
                    other => {
                        return Err(error_at(
                            source,
                            span(&value),
                            format!(
                                "unknown coupler routing policy `{other}`; expected `filter`, `route_all`, or `block_all`"
                            ),
                        ));
                    }
                };
                if routing.replace(parsed).is_some() {
                    return Err(error_at(source, device_span, "a device may only declare one routing policy"));
                }
            }
            Rule::ip_assignment_decl => {
                let value = meaningful(item).next().expect("grammar supplies IP assignment method");

                let parsed = match value.as_str() {
                    "dhcp" => false,
                    "fixed" => true,
                    other => {
                        return Err(error_at(
                            source,
                            span(&value),
                            format!("unknown IP assignment `{other}`; expected `dhcp` or `fixed`"),
                        ));
                    }
                };
                if ip_assignment.replace(parsed).is_some() {
                    return Err(error_at(source, device_span, "a device may declare ip_assignment only once"));
                }
            }
            Rule::ip_address_decl => {
                let value = meaningful(item).next().expect("grammar supplies IP address");

                let parsed = crate::parse_ipv4(&unquote(value, source)?)
                    .map_err(|message| error_at(source, device_span, message))?;
                if ip_address.replace(parsed).is_some() {
                    return Err(error_at(source, device_span, "a device may declare ip_address only once"));
                }
            }
            Rule::subnet_mask_decl => {
                let value = meaningful(item).next().expect("grammar supplies subnet mask");

                let parsed = crate::parse_ipv4(&unquote(value, source)?)
                    .map_err(|message| error_at(source, device_span, message))?;
                if subnet_mask.replace(parsed).is_some() {
                    return Err(error_at(source, device_span, "a device may declare subnet_mask only once"));
                }
            }
            Rule::default_gateway_decl => {
                let value = meaningful(item).next().expect("grammar supplies default gateway");

                let parsed = crate::parse_ipv4(&unquote(value, source)?)
                    .map_err(|message| error_at(source, device_span, message))?;
                if default_gateway.replace(parsed).is_some() {
                    return Err(error_at(source, device_span, "a device may declare default_gateway only once"));
                }
            }
            Rule::multicast_ttl_decl => {
                let value = meaningful(item).next().expect("grammar supplies multicast TTL");

                let parsed = u8::try_from(parse_u64(&value, source)?)
                    .map_err(|_| error_at(source, span(&value), "multicast TTL exceeds 255"))?;
                if multicast_ttl.replace(parsed).is_some() {
                    return Err(error_at(source, device_span, "a device may declare multicast_ttl only once"));
                }
            }
            Rule::friendly_name_decl => {
                let value = meaningful(item).next().expect("grammar supplies friendly name");
                let value_span = span(&value);

                let parsed = unquote(value, source)?;
                if parsed.chars().any(|character| u32::from(character) > u32::from(u8::MAX))
                    || parsed.chars().count() > 30
                {
                    return Err(error_at(source, value_span, "friendly_name must be at most 30 ISO-8859-1 octets"));
                }

                if friendly_name.replace(parsed).is_some() {
                    return Err(error_at(source, device_span, "a device may declare friendly_name only once"));
                }
            }
            Rule::additional_address_decl => {
                let declaration = span(&item);
                let mut fields = meaningful(item);
                let value = fields.next().expect("grammar supplies additional address");
                additional_address_spans.push(span(&value));
                let address = parse_individual_address(value, source)?;
                additional_individual_addresses.push(address);

                let mut says = Attributes::default();
                for item in fields.next().into_iter().flat_map(meaningful) {
                    says.take(item, declaration, source)?;
                }
                if says.labels != Labels::default() {
                    details.address_labels.insert(address, says.labels);
                }
            }
            // Routing security was once a device's own declaration. It is
            // the KNX/IP line's now, and a device that still declares it
            // is told where it went rather than met with a syntax error.
            Rule::ip_routing_decl => {
                return Err(error_at(
                    source,
                    span(&item),
                    "ip_routing belongs to the KNX/IP line the device routes on; declare it in that line's header",
                ));
            }
            Rule::ip_device_management_decl => {
                parse_unique_ip_service(item, source, device_span, "ip_device_management", &mut ip_device_management)?;
            }
            Rule::ip_tunnelling_decl => {
                parse_unique_ip_service(item, source, device_span, "ip_tunnelling", &mut ip_tunnelling)?;
            }
            Rule::ip_password_user_decl => {
                let value = meaningful(item).next().expect("grammar supplies IP password user");
                let value_span = span(&value);
                let value = u8::try_from(parse_u64(&value, source)?)
                    .map_err(|_| error_at(source, value_span, "IP user ID exceeds 255"))?;
                let value =
                    NonZeroU8::new(value).ok_or_else(|| error_at(source, value_span, "IP user ID zero is reserved"))?;
                ip_password_users.push(value);
            }
            Rule::ip_tunnelling_user_decl => {
                let mut values = meaningful(item);
                let user = values.next().expect("grammar supplies tunnelling user ID");
                let index = values.next().expect("grammar supplies tunnelling address index");
                let user_value = u8::try_from(parse_u64(&user, source)?)
                    .map_err(|_| error_at(source, span(&user), "IP user ID exceeds 255"))?;
                let user_id = NonZeroU8::new(user_value)
                    .ok_or_else(|| error_at(source, span(&user), "IP user ID zero is reserved"))?;
                let address_index = u8::try_from(parse_u64(&index, source)?)
                    .map_err(|_| error_at(source, span(&index), "tunnelling address index exceeds 255"))?;
                ip_tunnelling_users.push(IpTunnellingUserBinding { user_id, address_index });
            }
            Rule::serial_decl => {
                let declaration_span = span(&item);
                let value = meaningful(item).next().expect("grammar supplies serial");
                let value_span = span(&value);
                let value = unquote(value, source)?;

                let parsed = parse_serial(&value).map_err(|message| error_at(source, value_span, message))?;
                if serial.replace(parsed).is_some() {
                    return Err(error_at(source, device_span, "a device may only declare one serial"));
                }

                serial_decl_span = Some(declaration_span);
                serial_value_span = Some(value_span);
            }
            Rule::max_apdu_decl => {
                let value = meaningful(item).next().expect("grammar supplies APDU size");

                let parsed = u16::try_from(parse_u64(&value, source)?)
                    .map_err(|_| error_at(source, span(&value), "APDU size exceeds 65535"))?;
                if max_apdu.replace(parsed).is_some() {
                    return Err(error_at(source, device_span, "a device may only declare one max_apdu"));
                }
            }
            Rule::data_secure_decl => {
                let value = meaningful(item).next().expect("grammar supplies Data Secure mode");

                let parsed = match value.as_str() {
                    "enabled" => DataSecureMode::Enabled,
                    "disabled" => DataSecureMode::Disabled,
                    other => {
                        return Err(error_at(
                            source,
                            span(&value),
                            format!("unknown Data Secure mode `{other}`; expected `enabled` or `disabled`"),
                        ));
                    }
                };
                if data_secure.replace(parsed).is_some() {
                    return Err(error_at(source, device_span, "a device may only declare one data_secure mode"));
                }
            }
            Rule::rf_retransmitter_decl | Rule::rf_slow_resender_decl => {
                let rule = item.as_rule();
                let value = meaningful(item).next().expect("grammar supplies an RF switch");

                let (name, target) = match rule {
                    Rule::rf_retransmitter_decl => ("rf_retransmitter", &mut rf_retransmitter),
                    _ => ("rf_slow_resender", &mut rf_slow_resender),
                };

                let parsed = parse_switch(&value, name, source)?;
                if target.replace(parsed).is_some() {
                    return Err(error_at(source, device_span, format!("a device may only declare one {name}")));
                }
            }
            Rule::rf_ack_slots_decl => {
                if rf_ack_slots_span.replace(span(&item)).is_some() {
                    return Err(error_at(source, device_span, "a device may only declare one rf_ack_slots block"));
                }

                for entry in meaningful(item) {
                    let entry_span = span(&entry);
                    let mut fields = meaningful(entry);
                    let net = NetId::new(required_text(fields.next(), Rule::identifier))
                        .expect("the grammar's identifier rule is the net-id rule");
                    let number = fields.next().expect("grammar supplies a slot number");

                    let slot = u8::try_from(parse_u64(&number, source)?)
                        .ok()
                        .filter(|slot| (1..=63).contains(slot))
                        .ok_or_else(|| {
                            error_at(source, span(&number), "an acknowledge slot is 1 to 63; 0 is the media coupler's")
                        })?;
                    if rf_ack_slots.insert(net.clone(), slot).is_some() {
                        return Err(error_at(source, entry_span, format!("net `{}` has two acknowledge slots", net)));
                    }
                }
            }
            Rule::parameter_decl => parameters.push(parse_parameter(item, source)?),
            Rule::inactive_parameter_decl => inactive_parameters.push(parse_parameter(item, source)?),
            Rule::object_decl => {
                let object = parse_object(item, source)?;
                if objects.insert(object.com_object, object.clone()).is_some() {
                    return Err(error_at(source, object.span, format!("duplicate object {}", object.com_object)));
                }
            }
            Rule::inactive_object_decl => {
                let (id, object) = parse_inactive_object(item, source)?;
                let object_span = object.span;
                if inactive_objects.insert(id.clone(), object).is_some() {
                    return Err(error_at(source, object_span, format!("duplicate inactive object {id:?}")));
                }
            }
            rule => unreachable!("grammar yielded unexpected device rule {rule:?}"),
        }
    }

    let package = package.ok_or_else(|| error_at(source, device_span, "device is missing its `product`"))?;
    let catalog_item =
        catalog_item.ok_or_else(|| error_at(source, device_span, "device is missing its `catalog_item`"))?;
    let product = ProductReference::Package { package, catalog_item };

    match (address, place) {
        (Some(address), Some(ParsedPlace { at: SegmentRef { area, line, .. }, .. }))
            if (address.area(), address.line()) != (area, line) =>
        {
            let message = format!("device address {address} does not belong to enclosing area {area}, line {line}");
            return Err(error_at(source, device_span, message));
        }
        (Some(address), None) => {
            let message = format!("a device outside every area is on no line, so it cannot have the address {address}");
            return Err(error_at(source, device_span, message));
        }
        _ => {}
    }

    let any_ip_device_field = ip_assignment.is_some()
        || ip_address.is_some()
        || subnet_mask.is_some()
        || default_gateway.is_some()
        || multicast_ttl.is_some()
        || friendly_name.is_some()
        || !additional_individual_addresses.is_empty()
        || ip_device_management.is_some()
        || ip_tunnelling.is_some()
        || !ip_password_users.is_empty()
        || !ip_tunnelling_users.is_empty();

    let ip = if any_ip_device_field {
        // The line whose KNX/IP values are this device's: its own, or for
        // the coupler of a line (the device at address zero of its main
        // segment) the line above. Any other device, such as a KNXnet/IP
        // interface on a twisted-pair line, has no KNX/IP line; whether its
        // product has a KNX/IP side at all is for product-aware lowering to
        // say, since the hardware decides it.
        let is_line_coupler = address.is_some_and(|address| address.device() == 0);
        let ip_line = match place {
            Some(ParsedPlace { medium: Medium::Ip, ip_sides, .. }) => Some(ip_sides.own),
            Some(ParsedPlace { at, ip_sides, .. }) if is_line_coupler && at.is_main() => ip_sides.above,
            _ => None,
        };

        let assignment = match ip_assignment {
            Some(false) if ip_address.is_none() && subnet_mask.is_none() && default_gateway.is_none() => {
                IpAssignment::AutomaticDhcp
            }
            Some(false) => {
                return Err(error_at(
                    source,
                    device_span,
                    "DHCP assignment must not declare ip_address, subnet_mask, or default_gateway",
                ));
            }
            Some(true) => IpAssignment::Fixed {
                address: ip_address
                    .ok_or_else(|| error_at(source, device_span, "fixed IP assignment needs ip_address"))?,
                subnet_mask: subnet_mask
                    .ok_or_else(|| error_at(source, device_span, "fixed IP assignment needs subnet_mask"))?,
                default_gateway: default_gateway
                    .ok_or_else(|| error_at(source, device_span, "fixed IP assignment needs default_gateway"))?,
            },
            None => return Err(error_at(source, device_span, "IP configuration needs ip_assignment")),
        };
        let security = match (ip_device_management, ip_tunnelling) {
            (None, None) if ip_password_users.is_empty() && ip_tunnelling_users.is_empty() => None,
            (Some(device_management), Some(tunnelling)) => {
                // A KNX/IP line must declare its values. Its routing
                // security and secure timing are the line's where it says,
                // the defaults where it does not or where the device has no
                // KNX/IP line.
                let line = match ip_line {
                    Some(line) => Some(line.ok_or_else(|| {
                        error_at(source, device_span, "IP Secure configuration needs line project_installation_id")
                    })?),
                    None => None,
                };
                let multicast_latency_tolerance_ms =
                    IpLineConfiguration::multicast_latency_tolerance_ms_of(line.as_ref());
                let sync_latency_fraction = IpLineConfiguration::sync_latency_fraction_of(line.as_ref());

                Some(IpSecurityIntent {
                    routing: IpLineConfiguration::routing_of(line.as_ref()),
                    device_management,
                    tunnelling,
                    multicast_latency_tolerance_ms,
                    sync_latency_fraction,
                    tunnelling_users: ip_tunnelling_users,
                })
            }
            _ => {
                return Err(error_at(
                    source,
                    device_span,
                    "IP Secure configuration must declare ip_device_management and ip_tunnelling",
                ));
            }
        };
        ip_password_users.sort_unstable();
        if ip_password_users.windows(2).any(|users| users[0] == users[1]) {
            return Err(error_at(source, device_span, "IP password user IDs must be unique"));
        }

        ip_password_users.dedup();
        Some(IpDeviceConfiguration {
            assignment,
            multicast_ttl: multicast_ttl
                .ok_or_else(|| error_at(source, device_span, "IP configuration needs multicast_ttl"))?,
            friendly_name: friendly_name
                .ok_or_else(|| error_at(source, device_span, "IP configuration needs friendly_name"))?,
            additional_individual_addresses,
            security,
            password_users: ip_password_users,
        })
    } else {
        None
    };

    details.installation_hints = body.text(AttributeKeyword::InstallationHints);
    details.is_broken = body.is_on(AttributeKeyword::Broken);

    Ok(ProjectDevice {
        id,
        labels: body.labels,
        details,
        trade_spans,
        interface_net_spans,
        location: body.location,
        attributes: body.spans,
        active: active.unwrap_or(true),
        place: place.map(|place| place.at),
        medium: place.map(|place| place.medium),
        product,
        address,
        ip,
        routing,
        serial,
        address_decl_span,
        catalog_item_decl_span: catalog_item_decl_span.expect("a parsed device has a catalogue entry"),
        additional_address_spans,
        serial_decl_span,
        serial_value_span,
        max_apdu,
        data_secure: data_secure.unwrap_or_default(),
        rf: ProjectDeviceRf {
            retransmitter: rf_retransmitter.unwrap_or(false),
            slow_resender: rf_slow_resender.unwrap_or(false),
            ack_slots: rf_ack_slots,
            ack_slots_span: rf_ack_slots_span,
        },
        parameters,
        inactive_parameters,
        objects,
        inactive_objects,
        span: device_span,
    })
}

/// One of the connections a device offers to computers, with its number. Where
/// it names a net is added to `net_spans`.
fn parse_bus_interface(
    pair: Pair<'_, Rule>,
    net_spans: &mut Vec<(NetId, SourceSpan)>,
    source: &str,
) -> Result<(u8, BusInterface), ParseError> {
    let interface_span = span(&pair);
    let mut fields = meaningful(pair);
    let number = fields.next().expect("grammar supplies the number of the interface");
    let number = bounded_u8(&number, u8::MAX, "the number of an interface is 0..255", source)?;

    let mut body = Attributes::default();
    let mut nets = Vec::new();
    for item in fields {
        if item.as_rule() != Rule::primary_membership {
            body.take(item, interface_span, source)?;
            continue;
        }

        let net_span = span(&item);
        let net = NetId::new(required_text(meaningful(item).next(), Rule::identifier))
            .expect("the grammar's identifier rule is the net-id rule");
        net_spans.push((net.clone(), net_span));
        nets.push(net);
    }

    Ok((number, BusInterface { labels: body.labels, nets }))
}

fn parse_parameter(pair: Pair<'_, Rule>, source: &str) -> Result<ParameterAssignment, ParseError> {
    let assignment_span = span(&pair);
    let mut fields = meaningful(pair);
    let id = unquote(fields.next().expect("grammar supplies parameter ID"), source)?;
    let value = fields.next().expect("grammar supplies parameter value");
    let value = match value.as_rule() {
        Rule::number if value.as_str().contains('.') => ParamValue::Float(
            value.as_str().parse().map_err(|_| error_at(source, span(&value), "invalid floating-point value"))?,
        ),
        Rule::number => ParamValue::Integer(
            value.as_str().parse().map_err(|_| error_at(source, span(&value), "integer is too large"))?,
        ),
        Rule::quoted_string => ParamValue::Text(unquote(value, source)?),
        rule => unreachable!("grammar yielded unexpected parameter value {rule:?}"),
    };
    Ok(ParameterAssignment { id, value, span: assignment_span })
}

fn parse_object(pair: Pair<'_, Rule>, source: &str) -> Result<ProjectObjectConfiguration, ParseError> {
    let object_span = span(&pair);
    let mut fields = meaningful(pair);
    let number = fields.next().expect("grammar supplies object number");
    let com_object = u16::try_from(parse_u64(&number, source)?)
        .map_err(|_| error_at(source, span(&number), "communication object number exceeds 65535"))?;

    Ok(parse_object_body(fields, object_span, source)?.shown_as(com_object))
}

/// An object that the parameters hide, with its identifier.
fn parse_inactive_object(pair: Pair<'_, Rule>, source: &str) -> Result<(String, InactiveObject), ParseError> {
    let object_span = span(&pair);
    let mut fields = meaningful(pair);
    let id = unquote(fields.next().expect("grammar supplies object ID"), source)?;

    Ok((id, parse_object_body(fields, object_span, source)?))
}

/// What is said of an object between its braces.
fn parse_object_body<'p>(
    items: impl Iterator<Item = Pair<'p, Rule>>,
    object_span: SourceSpan,
    source: &str,
) -> Result<InactiveObject, ParseError> {
    let mut memberships = Vec::new();
    let mut flags = ObjectFlagOverrides::default();
    let mut saw_flags = false;
    let mut body = Attributes::default();
    for item in items {
        match item.as_rule() {
            Rule::primary_membership | Rule::additional_membership => {
                let role = if item.as_rule() == Rule::primary_membership {
                    MembershipRole::Primary
                } else {
                    MembershipRole::Additional
                };
                let membership_span = span(&item);
                let net = NetId::new(required_text(meaningful(item).next(), Rule::identifier))
                    .expect("the grammar's identifier rule is the net-id rule");
                memberships.push(ObjectMembership { net, role, span: membership_span });
            }
            Rule::name_decl | Rule::function_text_decl | Rule::description_decl | Rule::data_type_decl => {
                body.take(item, object_span, source)?;
            }
            Rule::flags_block if !saw_flags => {
                flags = parse_flags(item, source)?;
                saw_flags = true;
            }
            Rule::flags_block => return Err(error_at(source, span(&item), "an object may only have one flags block")),
            rule => unreachable!("grammar yielded unexpected object rule {rule:?}"),
        }
    }
    let texts = ObjectTexts {
        function: body.text(AttributeKeyword::FunctionText),
        name: body.labels.name,
        description: body.labels.description,
        dpt: body.dpt,
    };

    Ok(InactiveObject { texts, memberships, flags, span: object_span })
}

fn parse_flags(pair: Pair<'_, Rule>, source: &str) -> Result<ObjectFlagOverrides, ParseError> {
    let mut flags = ObjectFlagOverrides::default();

    for entry in meaningful(pair) {
        let mut fields = entry.into_inner();
        let name = fields.next().expect("grammar supplies flag name");
        let value = fields.next().expect("grammar supplies flag value");

        if name.as_str() == "priority" {
            let priority = match value.as_str() {
                "system" => ObjectPriority::System,
                "high" => ObjectPriority::High,
                "alarm" | "alert" => ObjectPriority::Alarm,
                "low" => ObjectPriority::Low,
                other => return Err(error_at(source, span(&value), format!("unknown object priority `{other}`"))),
            };

            set_once(&mut flags.priority, priority, "priority", span(&name), source)?;

            continue;
        }

        let enabled = match value.as_str() {
            "true" => true,
            "false" => false,
            _ => return Err(error_at(source, span(&value), "flag values are `true` or `false`")),
        };

        let slot = match name.as_str() {
            "communication" => &mut flags.communication,
            "read" => &mut flags.read,
            "write" => &mut flags.write,
            "transmit" => &mut flags.transmit,
            "update" => &mut flags.update,
            "read_on_init" => &mut flags.read_on_init,
            other => return Err(error_at(source, span(&name), format!("unknown object flag `{other}`"))),
        };

        set_once(slot, enabled, name.as_str(), span(&name), source)?;
    }

    Ok(flags)
}

fn parse_external_sender(pair: Pair<'_, Rule>, source: &str) -> Result<ExternalSender, ParseError> {
    let sender_span = span(&pair);
    let mut fields = meaningful(pair);
    let id = required_text(fields.next(), Rule::identifier);
    let address_decl = fields.next().expect("grammar supplies external address");
    let address = parse_individual_address(
        meaningful(address_decl).next().expect("grammar supplies external address value"),
        source,
    )?;
    let mut data_secure = DataSecureMode::Disabled;
    let mut nets = Vec::new();
    for field in fields {
        match field.as_rule() {
            Rule::data_secure_decl => {
                let value = meaningful(field).next().expect("grammar supplies Data Secure mode");
                data_secure = match value.as_str() {
                    "enabled" => DataSecureMode::Enabled,
                    "disabled" => DataSecureMode::Disabled,
                    other => {
                        return Err(error_at(
                            source,
                            span(&value),
                            format!("unknown Data Secure mode `{other}`; expected `enabled` or `disabled`"),
                        ));
                    }
                };
            }
            Rule::primary_membership => {
                nets.push(
                    NetId::new(required_text(meaningful(field).next(), Rule::identifier))
                        .expect("the grammar's identifier rule is the net-id rule"),
                );
            }
            rule => unreachable!("grammar yielded unexpected external-sender rule {rule:?}"),
        }
    }
    Ok(ExternalSender { id, address, data_secure, nets, span: sender_span })
}

fn meaningful(pair: Pair<'_, Rule>) -> impl Iterator<Item = Pair<'_, Rule>> {
    pair.into_inner().filter(|pair| !is_keyword(pair.as_rule()))
}

fn is_keyword(rule: Rule) -> bool {
    matches!(
        rule,
        Rule::kw_ga
            | Rule::kw_inactive
            | Rule::kw_net
            | Rule::kw_group_range
            | Rule::kw_name
            | Rule::kw_description
            | Rule::kw_comment
            | Rule::kw_space
            | Rule::kw_location
            | Rule::kw_central
            | Rule::kw_unfiltered
            | Rule::kw_security
            | Rule::kw_area
            | Rule::kw_line
            | Rule::kw_segment
            | Rule::kw_coupler
            | Rule::kw_medium
            | Rule::kw_domain
            | Rule::kw_project_installation_id
            | Rule::kw_multicast_latency_tolerance
            | Rule::kw_sync_latency_fraction
            | Rule::kw_device
            | Rule::kw_product
            | Rule::kw_package
            | Rule::kw_catalog_item
            | Rule::kw_language
            | Rule::kw_active
            | Rule::kw_address
            | Rule::kw_routing
            | Rule::kw_ip_assignment
            | Rule::kw_ip_address
            | Rule::kw_subnet_mask
            | Rule::kw_default_gateway
            | Rule::kw_multicast_ttl
            | Rule::kw_friendly_name
            | Rule::kw_additional_address
            | Rule::kw_ip_routing
            | Rule::kw_ip_device_management
            | Rule::kw_ip_tunnelling
            | Rule::kw_ip_password_user
            | Rule::kw_ip_tunnelling_user
            | Rule::kw_serial
            | Rule::kw_max_apdu
            | Rule::kw_data_secure
            | Rule::kw_rf_retransmitter
            | Rule::kw_rf_slow_resender
            | Rule::kw_rf_ack_slots
            | Rule::kw_param
            | Rule::kw_object
            | Rule::kw_on
            | Rule::kw_also
            | Rule::kw_flags
            | Rule::kw_external_sender
            | Rule::kw_project
            | Rule::kw_contract
            | Rule::kw_start
            | Rule::kw_end
            | Rule::kw_group_address_style
            | Rule::kw_todo
            | Rule::kw_about
            | Rule::kw_completion
            | Rule::kw_number
            | Rule::kw_usage
            | Rule::kw_default_line
            | Rule::kw_function
            | Rule::kw_role
            | Rule::kw_trade
            | Rule::kw_installation_hints
            | Rule::kw_broken
            | Rule::kw_bus_interface
            | Rule::kw_function_text
            | Rule::kw_type
    )
}

fn required_text(pair: Option<Pair<'_, Rule>>, expected: Rule) -> String {
    let pair = pair.expect("grammar supplies required field");
    debug_assert_eq!(pair.as_rule(), expected);
    pair.as_str().to_string()
}

/// A DPT as it is written everywhere: `1.001`, and `14.1200` where the number
/// of the subtype is longer. Both numbers have 16 bits, and those from 60000
/// on belong to the manufacturers. The main type alone, `13`, says how a value
/// is encoded and leaves open what it means.
pub(super) fn spell_dpt(main: u16, sub: Option<u16>) -> String {
    match sub {
        Some(sub) => format!("{main}.{sub:03}"),
        None => main.to_string(),
    }
}

fn canonical_dpt(value: &str, value_span: SourceSpan, source: &str) -> Result<String, ParseError> {
    let (main, sub) = value.split_once('.').map_or((value, None), |(main, sub)| (main, Some(sub)));
    let number =
        |digits: &str| digits.parse::<u16>().map_err(|_| error_at(source, value_span, "DPT number is too large"));

    Ok(spell_dpt(number(main)?, sub.map(number).transpose()?))
}

fn parse_group_address(pair: Pair<'_, Rule>, source: &str) -> Result<GroupAddress, ParseError> {
    pair.as_str().parse().map_err(|error| error_at(source, span(&pair), format!("group address: {error}")))
}

fn parse_individual_address(pair: Pair<'_, Rule>, source: &str) -> Result<IndividualAddress, ParseError> {
    pair.as_str().parse().map_err(|error| error_at(source, span(&pair), format!("individual address: {error}")))
}

fn bounded_u8(pair: &Pair<'_, Rule>, maximum: u8, message: &str, source: &str) -> Result<u8, ParseError> {
    let value = parse_u64(pair, source)?;
    u8::try_from(value).ok().filter(|value| *value <= maximum).ok_or_else(|| error_at(source, span(pair), message))
}

fn parse_u64(pair: &Pair<'_, Rule>, source: &str) -> Result<u64, ParseError> {
    pair.as_str().parse().map_err(|_| error_at(source, span(pair), "integer is too large"))
}

fn unquote(pair: Pair<'_, Rule>, source: &str) -> Result<String, ParseError> {
    let raw = pair.as_str();
    let mut value = String::new();
    let mut chars = raw[1..raw.len() - 1].chars();

    while let Some(character) = chars.next() {
        if character != '\\' {
            value.push(character);

            continue;
        }

        let escaped = chars.next().expect("grammar rejects trailing escapes");
        value.push(match escaped {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            '"' => '"',
            '\\' => '\\',
            _ => return Err(error_at(source, span(&pair), "unsupported string escape")),
        });
    }

    Ok(value)
}

fn set_once<T: Copy>(
    slot: &mut Option<T>,
    value: T,
    name: &str,
    value_span: SourceSpan,
    source: &str,
) -> Result<(), ParseError> {
    if slot.replace(value).is_some() {
        Err(error_at(source, value_span, format!("duplicate `{name}` override")))
    } else {
        Ok(())
    }
}

fn parse_serial(input: &str) -> Result<[u8; 6], &'static str> {
    let compact = input.replace(':', "");
    if compact.len() != 12 || !compact.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("serial number must contain 12 hexadecimal digits, optionally with a manufacturer separator");
    }

    let mut serial = [0; 6];

    for (index, byte) in serial.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&compact[index * 2..index * 2 + 2], 16).map_err(|_| "invalid serial number")?;
    }

    Ok(serial)
}

fn parse_unique_ip_service(
    item: Pair<'_, Rule>,
    source: &str,
    device_span: SourceSpan,
    name: &'static str,
    slot: &mut Option<IpServiceSecurity>,
) -> Result<(), ParseError> {
    let parsed = parse_ip_service_security(item, source, name)?;
    if slot.replace(parsed).is_some() {
        return Err(error_at(source, device_span, format!("a device may declare {name} only once")));
    }

    Ok(())
}

/// The `plain` or `secure` of the KNX/IP service family declaration `item`,
/// which is named `name` in a message.
fn parse_ip_service_security(
    item: Pair<'_, Rule>,
    source: &str,
    name: &'static str,
) -> Result<IpServiceSecurity, ParseError> {
    let value = meaningful(item).next().expect("grammar supplies IP service security");

    match value.as_str() {
        "plain" => Ok(IpServiceSecurity::Plain),
        "secure" => Ok(IpServiceSecurity::Secure),
        other => {
            Err(error_at(source, span(&value), format!("unknown {name} mode `{other}`; expected `plain` or `secure`")))
        }
    }
}

fn pest_error(error: pest::error::Error<Rule>) -> ParseError {
    let (line, column) = match error.line_col {
        LineColLocation::Pos(position) | LineColLocation::Span(position, _) => position,
    };
    let error_span = match error.location {
        InputLocation::Pos(position) => SourceSpan { start: position, end: position },
        InputLocation::Span((start, end)) => SourceSpan { start, end },
    };
    ParseError { message: error.variant.message().into_owned(), line, column, span: error_span }
}

fn span(pair: &Pair<'_, Rule>) -> SourceSpan {
    SourceSpan { start: pair.as_span().start(), end: pair.as_span().end() }
}

fn error_at(source: &str, error_span: SourceSpan, message: impl Into<String>) -> ParseError {
    let prefix = &source[..error_span.start.min(source.len())];
    ParseError {
        message: message.into(),
        line: prefix.bytes().filter(|byte| *byte == b'\n').count() + 1,
        column: prefix.rsplit_once('\n').map_or(prefix.len() + 1, |(_, tail)| tail.len() + 1),
        span: error_span,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROJECT: &str = r#"# bench project
language "de-DE"

ga kitchen_switch = 1/0/1
ga all_off = 0/0/1

net kitchen_switch : 1.001 {
    name "Kitchen switch"
    security authentication_confidentiality
}
net all_off : 1.001 { security authentication_confidentiality }

area 1 bench {
    line 1 main {
        medium tp1
        device button {
            product package:"sha256:1111111111111111111111111111111111111111111111111111111111111111"
            catalog_item "M-00FA_H-1_P-1_CI-1"
            address 1.1.10
            serial "00FA:00000001"
            data_secure enabled
            param "M-00FA_A-0001_P-1" = 3
            object 0 {
                on kitchen_switch
                flags { communication true transmit true }
            }
        }
        device relay {
            product package:"sha256:2222222222222222222222222222222222222222222222222222222222222222"
            catalog_item "M-00FA_H-1_P-2_CI-1"
            address 1.1.20
            data_secure enabled
            object 0 {
                on kitchen_switch
                also on all_off
                flags {
                    communication true
                    write true
                    update true
                    priority low
                }
            }
        }
    }
}

external_sender visualisation {
    address 1.1.250
    data_secure enabled
    on kitchen_switch
}
"#;

    #[test]
    fn parses_the_minimal_language_without_reformatting_it() {
        let project = AuthoredProject::parse(PROJECT).expect("project parses");
        assert_eq!(project.source(), PROJECT);
        assert_eq!(
            project.nets[&NetId::new("kitchen_switch").expect("literal is an identifier")].address,
            GroupAddress::from_three_level(1, 0, 1)
        );
        assert_eq!(
            project.nets[&NetId::new("kitchen_switch").expect("literal is an identifier")].labels.name.as_deref(),
            Some("Kitchen switch")
        );
        assert_eq!(project.devices["button"].serial, Some([0x00, 0xFA, 0, 0, 0, 1]));
        assert_eq!(project.language.as_deref(), Some("de-DE"));
        assert!(project.devices["button"].active);
        assert_eq!(project.devices["button"].data_secure, DataSecureMode::Enabled);
        assert_eq!(project.devices["relay"].data_secure, DataSecureMode::Enabled);
        assert_eq!(project.devices["relay"].objects[&0].memberships.len(), 2);
    }

    #[test]
    fn rejects_empty_or_duplicate_language_preferences() {
        let empty = PROJECT.replace("language \"de-DE\"", "language \"\"");
        let error = AuthoredProject::parse(empty).expect_err("empty language is rejected");
        assert!(error.message.contains("language cannot be empty"));

        let duplicate = PROJECT.replace("language \"de-DE\"", "language \"de-DE\" language \"en-US\"");
        let error = AuthoredProject::parse(duplicate).expect_err("duplicate language is rejected");
        assert!(error.message.contains("project may only declare one language"));
    }

    #[test]
    fn package_selector_keeps_the_exact_digest_and_catalog_item() {
        let relay = ProjectDeviceId::new("relay").expect("literal is an identifier");
        let project = AuthoredProject::parse(PROJECT).expect("project parses");

        assert_eq!(project.devices[&relay].product, ProductReference::Package {
            package: ProjectPackageId::from_bytes([0x22; 32]),
            catalog_item: "M-00FA_H-1_P-2_CI-1".into(),
        });
    }

    #[test]
    fn rejects_incomplete_duplicate_or_noncanonical_package_selectors() {
        let product = concat!(
            "product package:\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"\n",
            "            catalog_item \"M-00FA_H-1_P-2_CI-1\"",
        );
        for (replacement, expected) in [
            (
                "product package:\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"",
                "missing its `catalog_item`",
            ),
            (
                concat!(
                    "product package:\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"\n",
                    "            catalog_item \"M-00FA_H-1_P-2_CI-1\"\n",
                    "            catalog_item \"M-00FA_H-1_P-2_CI-2\"",
                ),
                "only declare one catalog_item",
            ),
            (
                concat!(
                    "product package:\"sha256:2222222222222222222222222222222222222222222222222222222222222222\"\n",
                    "            catalog_item \"\"",
                ),
                "CatalogItem ID cannot be empty",
            ),
        ] {
            let error = AuthoredProject::parse(PROJECT.replace(product, replacement))
                .expect_err("invalid selector is rejected");
            assert!(error.message.contains(expected), "{}", error.message);
        }

        for digest in [
            "sha256:22",
            "sha256:222222222222222222222222222222222222222222222222222222222222222G",
            "sha256:222222222222222222222222222222222222222222222222222222222222222A",
            "sha256-2222222222222222222222222222222222222222222222222222222222222222",
        ] {
            let source =
                PROJECT.replace("sha256:2222222222222222222222222222222222222222222222222222222222222222", digest);
            let error = AuthoredProject::parse(source).expect_err("noncanonical digest is rejected");
            assert!(error.message.contains("canonical sha256"));
        }

        let duplicate_product = PROJECT.replace(
            "catalog_item \"M-00FA_H-1_P-2_CI-1\"",
            concat!(
                "product package:\"sha256:3333333333333333333333333333333333333333333333333333333333333333\"\n",
                "            catalog_item \"M-00FA_H-1_P-2_CI-1\"",
            ),
        );
        let error = AuthoredProject::parse(duplicate_product).expect_err("duplicate product is rejected");
        assert!(error.message.contains("only declare one product"));

        assert!(
            AuthoredProject::parse(PROJECT.replace(
                "product package:\"sha256:1111111111111111111111111111111111111111111111111111111111111111\"",
                "product local:\"products/button.mtxml\"",
            ))
            .is_err()
        );
    }

    #[test]
    fn inactive_devices_are_explicit_and_active_is_the_default() {
        let project = AuthoredProject::parse(PROJECT.replace("device relay {", "device relay { active false"))
            .expect("inactive project parses");

        assert!(project.devices["button"].active);
        assert!(!project.devices["relay"].active);

        let error = AuthoredProject::parse(PROJECT.replace("device relay {", "device relay { active maybe"))
            .expect_err("unknown active state is rejected");
        assert!(error.message.contains("expected `true` or `false`"));
    }

    #[test]
    fn rejects_a_device_outside_its_enclosing_line() {
        let source = PROJECT.replace("address 1.1.10", "address 1.2.10");
        let error = AuthoredProject::parse(source).expect_err("wrong line is rejected");
        assert!(error.message.contains("does not belong"));
    }

    #[test]
    fn a_device_outside_every_area_has_no_address() {
        let device = |address: &str| {
            format!(
                "device spare {{ product package:\"sha256:{}\" catalog_item \"M-00FA_H-1_P-1_CI-1\" {address} }}",
                "0".repeat(64)
            )
        };
        let project = AuthoredProject::parse(device("")).expect("a device can be on no line");
        assert_eq!(project.devices_without_line().len(), 1);

        let error = AuthoredProject::parse(device("address 1.1.1")).expect_err("there is no line 1.1 around it");
        assert!(error.to_string().contains("outside every area"), "{error}");
    }

    #[test]
    fn rejects_an_orphan_group_address() {
        let source = PROJECT.replace("net all_off : 1.001 { security authentication_confidentiality }", "");
        let error = AuthoredProject::parse(source).expect_err("orphan address is rejected");
        assert!(error.message.contains("no matching `net`"));
    }

    #[test]
    fn comments_escapes_and_negative_values_are_grammar_features() {
        let source = PROJECT
            .replace("param \"M-00FA_A-0001_P-1\" = 3", "param \"M-00FA_A-0001_P-1\" = -1.5 // retained")
            .replace("catalog_item \"M-00FA_H-1_P-1_CI-1\"", "catalog_item \"M-00FA_H-1_P-1_CI-\\\"1\"");
        let project = AuthoredProject::parse(source).expect("extended lexical forms parse");
        assert_eq!(project.devices["button"].parameters[0].value, ParamValue::Float(-1.5));
    }

    #[test]
    fn settings_can_wait_for_their_object() {
        let id = "M-00FA_A-0001_O-9_R-2";
        let waiting = |net: &str| {
            let object = format!("inactive object \"{id}\" {{ name \"Later\" on {net} flags {{ read true }} }}");
            PROJECT.replace("param \"M-00FA_A-0001_P-1\" = 3", &format!("param \"M-00FA_A-0001_P-1\" = 3 {object}"))
        };
        let project = AuthoredProject::parse(PROJECT).expect("the project parses");
        let net = project.nets.keys().next().expect("the project has a net").as_str();

        let project = AuthoredProject::parse(waiting(net)).expect("the project parses");
        let device = &project.devices["button"];
        let object = &device.inactive_objects[id];
        assert_eq!((object.texts.name.as_deref(), object.flags.read), (Some("Later"), Some(true)));
        assert_eq!(object.memberships[0].net.as_str(), net);
        assert!(device.objects.values().all(|object| object.texts.name.is_none()), "nothing is loaded of it");

        let elsewhere = AuthoredProject::parse(waiting("nowhere")).expect("the project parses");
        let error = elsewhere.validate_download().expect_err("there is no such net");
        assert!(error.diagnostics().iter().any(|problem| problem.message.contains("unknown net `nowhere`")));
    }

    #[test]
    fn a_value_can_wait_for_its_parameter() {
        let waiting = "inactive param \"M-00FA_A-0001_P-2\" = \"later\"";
        let source =
            PROJECT.replace("param \"M-00FA_A-0001_P-1\" = 3", &format!("param \"M-00FA_A-0001_P-1\" = 3 {waiting}"));
        let project = AuthoredProject::parse(source.clone()).expect("the project parses");
        let device = &project.devices["button"];
        assert_eq!(device.parameters.len(), 1);
        assert_eq!(device.inactive_parameters[0].id, "M-00FA_A-0001_P-2");
        assert_eq!(device.inactive_parameters[0].value, ParamValue::Text("later".into()));

        // A parameter has one value, in effect or not.
        let twice = AuthoredProject::parse(source.replace("_P-2", "_P-1")).expect("the project parses");
        let error = twice.validate_download().expect_err("two values are rejected");
        assert!(error.diagnostics().iter().any(|problem| problem.message.contains("more than once")));
    }

    #[test]
    fn keywords_require_a_token_boundary() {
        let error = AuthoredProject::parse("garbage x = 1/0/1").expect_err("keyword prefix is rejected");
        assert_eq!(error.line, 1);
    }

    #[test]
    fn rejects_an_unknown_data_secure_mode() {
        let source = PROJECT.replace("data_secure enabled", "data_secure maybe");
        let error = AuthoredProject::parse(source).expect_err("unknown mode is rejected");
        assert!(error.message.contains("expected `enabled` or `disabled`"));
    }

    #[test]
    fn omitted_data_secure_mode_defaults_to_disabled() {
        let source = PROJECT.replacen("            data_secure enabled\n", "", 1);
        let project = AuthoredProject::parse(source).expect("project parses");
        assert_eq!(project.devices["button"].data_secure, DataSecureMode::Disabled);
    }

    #[test]
    fn parses_typed_rf_and_coupler_values() {
        let source = r#"area 1 installation {
    line 2 radio {
        medium rf
        domain "00:FA:12:34:56:78"
        device rf_coupler {
            product package:"sha256:3333333333333333333333333333333333333333333333333333333333333333"
            catalog_item "M-00FA_H-3_P-1_CI-1"
            address 1.2.0
            routing route_all
        }
    }
}"#;

        let project = AuthoredProject::parse(source).expect("open-medium project parses");

        assert_eq!(
            project.line_topology(1, 2).expect("RF line exists").domain,
            Some(DomainAddress::Rf([0x00, 0xFA, 0x12, 0x34, 0x56, 0x78]))
        );
        assert_eq!(project.devices["rf_coupler"].routing, Some(CouplerRoutingPolicy::RouteAll));
    }

    #[test]
    fn parses_complete_tool_managed_ip_and_secure_service_intent() {
        let source = r#"area 1 installation {
    line 0 backbone {
        medium ip
        domain "224.0.23.12"
        project_installation_id 42.3
        multicast_latency_tolerance 50
        sync_latency_fraction 4
        ip_routing secure
        device router {
            product package:"sha256:4444444444444444444444444444444444444444444444444444444444444444"
            catalog_item "M-00FA_H-4_P-1_CI-1"
            address 1.0.1
            ip_assignment fixed
            ip_address "192.0.2.10"
            subnet_mask "255.255.255.0"
            default_gateway "192.0.2.1"
            multicast_ttl 16
            friendly_name "Main IP Router"
            additional_address 1.0.2
            ip_device_management secure
            ip_tunnelling secure
            ip_password_user 1
            ip_tunnelling_user 1 1
        }
    }
}"#;

        let project = AuthoredProject::parse(source).expect("KNX/IP project parses");
        let line = project.line_topology(1, 0).expect("IP backbone exists");
        assert_eq!(line.domain, Some(DomainAddress::Ip([224, 0, 23, 12])));
        assert_eq!(line.ip.expect("line IP values").project_installation_id.encode(), 0x02a3);
        let device = &project.devices["router"];
        let ip = device.ip.as_ref().expect("device IP values");
        assert!(matches!(ip.assignment, IpAssignment::Fixed { address: [192, 0, 2, 10], .. }));
        let security = ip.security.as_ref().expect("IP Secure intent");
        assert_eq!(security.routing, IpServiceSecurity::Secure);
        assert_eq!(security.multicast_latency_tolerance_ms, 50);
        assert_eq!(security.tunnelling_users[0].address_index, 1);
    }

    /// A KNXnet/IP router is the coupler of the line it serves and has its
    /// KNX/IP side on the line above, whichever of the two is declared
    /// first. Any other device of that line has no KNX/IP line: it may
    /// declare IP values, whose side its hardware decides. A device takes
    /// the routing security and secure timing of its KNX/IP line, or the
    /// defaults where it has none.
    #[test]
    fn a_line_coupler_below_an_ip_line_takes_its_ip_side_from_that_line() {
        let product = concat!(
            "product package:\"sha256:4444444444444444444444444444444444444444444444444444444444444444\" ",
            "catalog_item \"M-00FA_H-4_P-1_CI-1\"",
        );
        let ip_fields = "ip_assignment dhcp multicast_ttl 16 friendly_name \"Line router\"";
        let secure = "ip_device_management secure ip_tunnelling plain ip_password_user 1";
        let main_line = concat!(
            "line 0 main { medium ip domain \"224.0.23.12\" project_installation_id 42.3 ",
            "multicast_latency_tolerance 50 sync_latency_fraction 4 ip_routing secure }",
        );
        let served = |device: &str| format!("line 1 served {{ medium tp1 {device} }}");
        let router = format!("device router {{ {product} address 1.1.0 routing filter {ip_fields} {secure} }}");

        for lines in [format!("{main_line} {}", served(&router)), format!("{} {main_line}", served(&router))] {
            let project = AuthoredProject::parse(format!("area 1 installation {{ {lines} }}")).expect("router parses");
            let device = &project.devices["router"];
            assert_eq!(device.medium, Some(Medium::Tp1));

            let security = device.ip.as_ref().expect("router IP values").security.as_ref().expect("IP Secure intent");
            assert_eq!(security.routing, IpServiceSecurity::Secure);
            assert_eq!(security.multicast_latency_tolerance_ms, 50);
            assert_eq!(security.sync_latency_fraction, 4);
            assert_eq!(project.ip_line_of(device).expect("the line above").line, 0);
        }

        let beside = format!("device beside {{ {product} address 1.1.5 {ip_fields} }}");
        let project = AuthoredProject::parse(format!("area 1 installation {{ {main_line} {} }}", served(&beside)))
            .expect("a device at another address may declare IP values");

        assert!(project.ip_line_of(&project.devices["beside"]).is_none());

        let twisted_pair = "line 0 main { medium tp1 }";
        let project = AuthoredProject::parse(format!("area 1 installation {{ {twisted_pair} {} }}", served(&router)))
            .expect("a coupler below a twisted-pair line may declare IP values");
        let ip = project.devices["router"].ip.as_ref().expect("router IP values");
        let security = ip.security.as_ref().expect("IP Secure intent");

        assert_eq!(security.routing, IpServiceSecurity::Plain);
        assert_eq!(security.multicast_latency_tolerance_ms, 2000);
        assert_eq!(security.sync_latency_fraction, 26);
    }

    /// Routing security is the KNX/IP line's. A device that declares it
    /// is told where it belongs, and a line of another medium may not
    /// declare it.
    #[test]
    fn routing_security_is_declared_by_the_ip_line_only() {
        let product = concat!(
            "product package:\"sha256:4444444444444444444444444444444444444444444444444444444444444444\" ",
            "catalog_item \"M-00FA_H-4_P-1_CI-1\"",
        );
        let on_device = format!(
            "area 1 a {{ line 0 main {{ medium ip domain \"224.0.23.12\" project_installation_id 1.0 \
             device router {{ {product} address 1.0.1 ip_assignment dhcp multicast_ttl 16 friendly_name \"R\" \
             ip_routing secure ip_device_management secure ip_tunnelling secure ip_password_user 1 }} }} }}"
        );
        let error = AuthoredProject::parse(on_device).expect_err("a device may not declare routing security");
        assert!(error.message.contains("ip_routing belongs to the KNX/IP line"), "{}", error.message);

        let on_twisted_pair = "area 1 a { line 1 l { medium tp1 ip_routing secure } }";
        let error = AuthoredProject::parse(on_twisted_pair).expect_err("only an IP line declares routing security");
        assert!(error.message.contains("only an IP line may declare IP installation values"), "{}", error.message);
    }

    #[test]
    fn rejects_removed_medium_malformed_domain_and_routing_tokens() {
        let product = concat!(
            "product package:\"sha256:0000000000000000000000000000000000000000000000000000000000000000\" ",
            "catalog_item \"M-00FA_H-1_P-1_CI-1\"",
        );
        let removed_medium = format!("area 1 a {{ line 1 l {{ medium pl device d {{ {product} address 1.1.1 }} }} }}");
        let error = AuthoredProject::parse(removed_medium).expect_err("removed PL medium is rejected");
        assert!(error.message.contains("unknown medium `pl`"));

        let malformed_domain =
            format!("area 1 a {{ line 1 l {{ medium rf domain \"123\" device d {{ {product} address 1.1.1 }} }} }}");
        let error = AuthoredProject::parse(malformed_domain).expect_err("short domain is rejected");
        assert!(error.message.contains("twelve hexadecimal digits"));

        // Whether a device is an RF Ready or an RF Multi device is its
        // product's to say; a project that still says it is refused.
        let authored_rf_mode = format!(
            "area 1 a {{ line 1 l {{ medium rf domain \"00:FA:12:34:56:78\" device d {{ {product} address 1.1.1 rf_mode multi }} }} }}"
        );
        AuthoredProject::parse(authored_rf_mode).expect_err("an authored RF mode is rejected");

        // What the project keeps of an RF device: its two switches and the
        // acknowledge slot of each net it receives, 1 to 63.
        let rf_device = |items: &str| {
            format!(
                "ga light_net = 1/0/1\nnet light_net : 1.001 {{ security automatic }}\n\
                 area 1 a {{ line 1 l {{ medium rf domain \"00:FA:12:34:56:78\" device d {{ {product} address 1.1.1 \
                 object 0 {{ on light_net }} {items} }} }} }}"
            )
        };
        let project = AuthoredProject::parse(rf_device(
            "rf_retransmitter true rf_slow_resender false rf_ack_slots { light_net 3 }",
        ))
        .expect("RF settings parse");
        let rf = &project.devices.values().next().expect("one device").rf;
        assert!(rf.retransmitter && !rf.slow_resender);
        assert_eq!(rf.ack_slots.get(&NetId::new("light_net").expect("literal is an identifier")), Some(&3));

        project.validate_download().expect("a slot of a net the device receives is valid");

        for (items, message) in [
            ("rf_ack_slots { light_net 0 }", "1 to 63"),
            ("rf_ack_slots { light_net 64 }", "1 to 63"),
            ("rf_ack_slots { light_net 1 light_net 2 }", "two acknowledge slots"),
            ("rf_retransmitter maybe", "expected `true` or `false`"),
        ] {
            let parsed = AuthoredProject::parse(rf_device(items));
            assert!(parsed.expect_err(items).message.contains(message), "{items}");
        }

        let unknown = AuthoredProject::parse(rf_device("rf_ack_slots { other_net 1 }")).expect("parses");
        assert!(unknown.validate_download().is_err(), "a slot of an unknown net is refused");

        let unknown_routing =
            format!("area 1 a {{ line 1 l {{ medium tp1 device d {{ {product} address 1.1.0 routing maybe }} }} }}");
        let error = AuthoredProject::parse(unknown_routing).expect_err("unknown routing policy is rejected");
        assert!(error.message.contains("expected `filter`, `route_all`, or `block_all`"));
    }
}
