//! Present the load procedure the download builder makes for the edited
//! device.
//!
//! The rows are the builder's load controls, in the product schema's own
//! vocabulary. An interpreter resolves them against the device while
//! executing, so the management traffic of a download is not visible here. A
//! [`PlannedPart`](super::PlannedPart) has it beside the rows, as far as it
//! can be known without the device.

use zweidraehte_commissioning::DownloadBuild;
use zweidraehte_download::procedure::{Control, InternalAction};
use zweidraehte_download::{ImageRange, ProcedureStep};

/// The procedure tab's rows, or why none could be built.
#[derive(Debug, Default)]
pub struct ProcedureView {
    /// Facts about the build shown above the control list.
    pub header: Vec<String>,
    pub rows: Vec<ProcedureRow>,
    /// Build failure, shown in place of rows.
    pub message: Option<String>,
}

/// One load control, summarized for the list and expanded for details.
#[derive(Debug, Clone)]
pub struct ProcedureRow {
    pub operation: &'static str,
    /// What the control does to the device.
    pub step: ProcedureStep,
    /// The octets of the image the control writes, where it writes any.
    pub transfer: Option<ImageRange>,
    pub summary: String,
    /// The download kinds the control applies to.
    pub sections: String,
    pub secure_only: bool,
    /// Every attribute of the control as labelled values. A value may span
    /// lines.
    pub detail: Vec<DetailField>,
}

/// One labelled value in the control detail pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailField {
    pub label: String,
    pub value: String,
}

impl ProcedureView {
    /// Present the procedure of `build`.
    pub(crate) fn new(build: &DownloadBuild) -> Self {
        procedure_view(build)
    }
}

fn procedure_view(build: &DownloadBuild) -> ProcedureView {
    let image_bytes: u32 =
        build.build.image.iter().flat_map(|image| image.segments()).map(|segment| segment.size()).sum();
    let controls = build.build.procedure.as_ref().map_or(0, |procedure| procedure.controls().len());
    let mut header = vec![
        format!("Mask: {}", build.mask_id),
        // TODO: the sections changed since the last deployment, once the
        // project tracks programming state for the builder.
        "Download: full".to_owned(),
        format!("Image: {image_bytes} bytes, {controls} controls"),
        format!("Required APDU length: {}", build.build.required_apdu_length),
    ];

    let Some(procedure) = &build.build.procedure else {
        header.push("Procedure: none".to_owned());

        return ProcedureView { header, ..ProcedureView::default() };
    };

    ProcedureView {
        header,
        rows: procedure
            .controls()
            .iter()
            .zip(&build.transfers)
            .map(|(control, transfer)| row(control, *transfer))
            .collect(),
        message: None,
    }
}

fn row(control: &Control, transfer: Option<ImageRange>) -> ProcedureRow {
    let step = ProcedureStep::of(control);
    let sections = control.applies_to().as_str().to_owned();
    let secure_only = control.secure_only();

    let Some(record) = control.as_record() else {
        let description = match control.as_internal() {
            Some(InternalAction::FactoryDataOptimization { erase_code, .. }) => {
                format!("factory data optimization after erase code {erase_code}")
            }
            Some(other) => format!("{other:?}"),
            None => String::new(),
        };

        return ProcedureRow {
            operation: "Internal",
            step,
            transfer,
            summary: description.clone(),
            sections,
            secure_only,
            detail: vec![DetailField { label: "Action".into(), value: description }],
        };
    };

    // The product schema's XML is the control's own vocabulary; show its
    // attributes as the schema names them.
    let xml = quick_xml::se::to_string(record).unwrap_or_else(|error| format!("<unserializable: {error}>"));
    let attributes = attributes(&xml);
    let summary =
        attributes.iter().map(|field| format!("{}={}", field.label, field.value)).collect::<Vec<_>>().join(" ");
    let mut detail = attributes;

    if let Some(original) = control.transformed_from() {
        detail.push(DetailField {
            label: "Transformed from".into(),
            value: quick_xml::se::to_string(original).unwrap_or_else(|error| format!("<unserializable: {error}>")),
        });
    }

    if let Some(task) = control.task_identity() {
        detail.push(DetailField {
            label: "Task application ID".into(),
            value: task.application_id.as_deref().map_or_else(|| "unpatched".to_owned(), hex),
        });
        detail.push(DetailField { label: "Task PEI type".into(), value: task.pei_type.to_string() });
    }

    detail.push(DetailField { label: "XML".into(), value: xml });

    let element = record.element_name();

    ProcedureRow {
        operation: element.strip_prefix("LdCtrl").unwrap_or(element),
        step,
        transfer,
        summary,
        sections,
        secure_only,
        detail,
    }
}

/// The attributes of the outermost element in `xml`, in document order.
fn attributes(xml: &str) -> Vec<DetailField> {
    let mut reader = quick_xml::Reader::from_str(xml);

    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(start) | quick_xml::events::Event::Empty(start)) => {
                return start
                    .attributes()
                    .flatten()
                    .map(|attribute| DetailField {
                        label: String::from_utf8_lossy(attribute.key.as_ref()).into_owned(),
                        value: attribute.unescape_value().map(|value| value.into_owned()).unwrap_or_default(),
                    })
                    .collect();
            }
            Ok(quick_xml::events::Event::Eof) | Err(_) => return Vec::new(),
            Ok(_) => {}
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}
