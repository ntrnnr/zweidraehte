use super::*;
use crate::options::DownloadOptions;
use crate::profile::{DeviceAccess, DeviceProfile, ProcedureKind};
use zweidraehte_ets_files::MasterData;
use zweidraehte_ets_files::schema::{
    LdCtrlConnect, LdCtrlDelay, LdCtrlDisconnect, LdCtrlProgressText, LdCtrlRestart, LdCtrlTaskSegment, LdCtrlWriteMem,
};

// ------------------------------------------------------------------------
// Shorthand
// ------------------------------------------------------------------------

/// Controls by letter: `C`onnect, `D`isconnect, `R`estart, `W`rite (active),
/// `X` delay (inactive), `P`rogress text.
fn procedure(shape: &str) -> Procedure {
    Procedure::from_controls(
        shape
            .chars()
            .map(|letter| {
                Control::record(match letter {
                    'C' => LoadControl::LdCtrlConnect(LdCtrlConnect::default()),
                    'D' => LoadControl::LdCtrlDisconnect(LdCtrlDisconnect::default()),
                    'R' => LoadControl::LdCtrlRestart(LdCtrlRestart::default()),
                    'W' => LoadControl::LdCtrlWriteMem(LdCtrlWriteMem::default()),
                    'X' => LoadControl::LdCtrlDelay(LdCtrlDelay::default()),
                    'P' => LoadControl::LdCtrlProgressText(LdCtrlProgressText::default()),
                    other => panic!("no control for {other}"),
                })
                .unwrap()
            })
            .collect(),
    )
}

fn shape(procedure: &Procedure) -> String {
    procedure
        .controls()
        .iter()
        .map(|control| match control.as_record() {
            Some(LoadControl::LdCtrlConnect(_)) => 'C',
            Some(LoadControl::LdCtrlDisconnect(_)) => 'D',
            Some(LoadControl::LdCtrlRestart(_)) => 'R',
            Some(LoadControl::LdCtrlWriteMem(_)) => 'W',
            Some(LoadControl::LdCtrlDelay(_)) => 'X',
            Some(LoadControl::LdCtrlProgressText(_)) => 'P',
            _ => '?',
        })
        .collect()
}

fn corrected(input: &str) -> Result<String, ProcedureError> {
    let mut procedure = procedure(input);
    procedure.correct_anomalies()?;

    Ok(shape(&procedure))
}

// ------------------------------------------------------------------------
// Connection normalization
// ------------------------------------------------------------------------

#[test]
fn normalization_brackets_active_controls() {
    for (input, expected) in [
        ("", ""),
        ("W", "CWD"),
        ("XW", "XCWD"),
        ("X", "X"),
        ("P", "CPD"),
        ("CWDCWD", "CWWD"),
        ("CCW", "CWD"),
        ("CWDD", "CWD"),
        ("CRRD", "CRD"),
        ("CRD", "CRD"),
        ("WRRW", "CWRWD"),
    ] {
        assert_eq!(corrected(input).as_deref(), Ok(expected), "{input}");
    }
}

/// Shapes observed while diagnosing products whose own procedure was a lone
/// disconnect: every shape that removes the first control is refused, the
/// others normalize.
#[test]
fn removing_the_first_control_is_refused() {
    for input in ["D", "DD", "DR", "DC", "DCD"] {
        assert_eq!(corrected(input), Err(ProcedureError::LeadingDisconnect), "{input}");
    }

    for (input, expected) in [("", ""), ("R", "CRD"), ("RD", "CRD"), ("C", "CD"), ("CDD", "CD"), ("CDCD", "CD")] {
        assert_eq!(corrected(input).as_deref(), Ok(expected), "{input}");
    }
}

// ------------------------------------------------------------------------
// Controls and cursors
// ------------------------------------------------------------------------

#[test]
fn applies_to_defaults_to_auto_and_is_validated() {
    let mut control = Control::record(LoadControl::LdCtrlConnect(LdCtrlConnect::default())).unwrap();
    assert_eq!(control.applies_to(), AppliesTo::Auto);

    control.set_applies_to(AppliesTo::FullOrParameters);

    assert_eq!(control.as_record().unwrap().applies_to(), Some("full,par"));

    let invalid =
        LoadControl::LdCtrlConnect(LdCtrlConnect { applies_to: Some("sometimes".into()), ..LdCtrlConnect::default() });

    assert!(matches!(Control::record(invalid), Err(ProcedureError::AppliesTo(_))));
    assert_eq!(
        Control::internal(InternalAction::FactoryDataOptimization {
            erase_code: 7,
            restored: std::sync::Arc::new(crate::factory::Restored {
                proof: crate::factory::FactoryProof::None,
                segments: Vec::new(),
            }),
        })
        .applies_to(),
        AppliesTo::All
    );
}

#[test]
fn only_task_segments_carry_a_task_identity() {
    let task = Control::record(LoadControl::LdCtrlTaskSegment(LdCtrlTaskSegment::default())).unwrap();
    let connect = Control::record(LoadControl::LdCtrlConnect(LdCtrlConnect::default())).unwrap();

    assert_eq!(task.task_identity(), Some(&TaskIdentity::default()));
    assert_eq!(connect.task_identity(), None);
}

#[test]
fn cursors_advance_once_per_insertion_and_are_not_rebased() {
    let mut procedure = procedure("CWD");
    let mut before_disconnect = procedure.find_last(Control::is_disconnect).unwrap();
    let mut at_write = procedure.find_first(|control| !control.is_connect()).unwrap();

    procedure
        .insert(&mut before_disconnect, Control::record(LoadControl::LdCtrlRestart(LdCtrlRestart::default())).unwrap());
    procedure
        .insert(&mut before_disconnect, Control::record(LoadControl::LdCtrlDelay(LdCtrlDelay::default())).unwrap());

    assert_eq!(shape(&procedure), "CWRXD");
    assert_eq!(before_disconnect.index(), 4);

    // A sequence advances the cursor by one, not by its length.
    procedure.insert_all(&mut at_write, self::procedure("XX").into_controls());

    assert_eq!(shape(&procedure), "CXXWRXD");
    assert_eq!(at_write.index(), 2);

    // The earlier cursor still holds its old index.
    assert_eq!(before_disconnect.index(), 4);
}

// ------------------------------------------------------------------------
// Mask procedure selection
// ------------------------------------------------------------------------

const MASTER_DATA: &str = r#"<KNX xmlns="http://knx.org/xml/project/23">
  <MasterData Id="MD-1" Version="1"><MaskVersions>
    <MaskVersion Id="MV-07B0" MaskVersion="1968" Name="System B" ManagementModel="SystemB">
      <HawkConfigurationData>
        <Procedures>
          <Procedure ProcedureType="Load" ProcedureSubType="ap1" Access="remote"><LdCtrlDelay MilliSeconds="1" /></Procedure>
          <Procedure ProcedureType="Load" ProcedureSubType="all" Access="remote"><LdCtrlDelay MilliSeconds="2" /></Procedure>
          <Procedure ProcedureType="Load" ProcedureSubType="par,grp" Access="local1"><LdCtrlDelay MilliSeconds="3" /></Procedure>
          <Procedure ProcedureType="Load" ProcedureSubType="par,grp" Access="remote"><LdCtrlDelay MilliSeconds="4" AppliesTo="par" /></Procedure>
          <Procedure ProcedureType="Load" ProcedureSubType="grp" Access="remote"><LdCtrlDelay MilliSeconds="5" /></Procedure>
          <Procedure ProcedureType="Load" ProcedureSubType="cfg" Access="remote"><LdCtrlDelay MilliSeconds="6" /></Procedure>
          <Procedure ProcedureType="Unload" ProcedureSubType="all" Access="remote"><LdCtrlDelay MilliSeconds="7" /></Procedure>
        </Procedures>
      </HawkConfigurationData>
    </MaskVersion>
    <MaskVersion Id="MV-0705" MaskVersion="1797" Name="System 7" ManagementModel="BimM112">
      <HawkConfigurationData>
        <Procedures>
          <Procedure ProcedureType="Unload" ProcedureSubType="all" Access="remote"><LdCtrlDelay MilliSeconds="8" /></Procedure>
        </Procedures>
      </HawkConfigurationData>
    </MaskVersion>
  </MaskVersions></MasterData>
</KNX>"#;

fn select(
    mask: &str,
    kind: ProcedureKind,
    options: u32,
    has_second_application: bool,
    access: DeviceAccess,
) -> Option<u16> {
    let master: MasterData = MASTER_DATA.parse().unwrap();
    let profile = DeviceProfile::from_master_data(&master, mask, 0, Vec::new()).unwrap();
    let procedure =
        select_mask_procedure(&profile, kind, DownloadOptions::from_bits(options), has_second_application, access)
            .unwrap()?;

    Some(match procedure.controls().first().and_then(Control::as_record) {
        Some(LoadControl::LdCtrlDelay(delay)) => delay.milli_seconds,
        None => 0,
        other => panic!("unexpected control {other:?}"),
    })
}

#[test]
fn selection_ranks_subtypes_against_the_request() {
    use DeviceAccess::Remote;
    use ProcedureKind::Load;

    // Without a second program, 0xFF is cleared to 0xBF and ap1 matches exactly.
    assert_eq!(select("MV-07B0", Load, 0xFF, false, Remote), Some(1));

    // With one, ap1 is excluded and `all` matches exactly.
    assert_eq!(select("MV-07B0", Load, 0xFF, true, Remote), Some(2));

    // `par,grp` for local1 is skipped for remote access.
    assert_eq!(select("MV-07B0", Load, 0x03, false, Remote), Some(4));
    assert_eq!(select("MV-07B0", Load, 0x03, false, DeviceAccess::Local1), Some(3));

    // Parameters only: no exact subtype; `par,grp` outranks `all` and ap1.
    assert_eq!(select("MV-07B0", Load, 0x01, false, Remote), Some(4));
    assert_eq!(select("MV-07B0", Load, 0x02, false, Remote), Some(5));

    // Configuration only.
    assert_eq!(select("MV-07B0", Load, 0x000C_0008, false, Remote), Some(6));
    assert_eq!(select("MV-07B0", ProcedureKind::Unload, 0xFF, true, Remote), Some(7));
}

#[test]
fn configuration_load_without_exact_match_is_empty_not_absent() {
    use DeviceAccess::Remote;

    // Only the IP bit: `cfg` shares it but is not exact, so the procedure is
    // empty rather than the weaker candidate.
    assert_eq!(select("MV-07B0", ProcedureKind::Load, 0x08, false, Remote), Some(0));
    assert_eq!(select("MV-0705", ProcedureKind::Load, 0x08, false, Remote), Some(0));

    // Any other request without a candidate has no procedure.
    assert_eq!(select("MV-0705", ProcedureKind::Load, 0xFF, false, Remote), None);
}

#[test]
fn selected_controls_apply_to_everything() {
    let master: MasterData = MASTER_DATA.parse().unwrap();
    let profile = DeviceProfile::from_master_data(&master, "MV-07B0", 0, Vec::new()).unwrap();
    let procedure = select_mask_procedure(
        &profile,
        ProcedureKind::Load,
        DownloadOptions::from_bits(0x03),
        false,
        DeviceAccess::Remote,
    )
    .unwrap()
    .unwrap();

    // The source declares `par`; mask controls are forced to `all`.
    assert_eq!(procedure.controls()[0].applies_to(), AppliesTo::All);
}

#[test]
fn only_a_connect_at_the_start_and_a_disconnect_at_the_end_are_stripped_together() {
    let stripped = |text: &str| {
        let mut procedure = procedure(text);
        procedure.strip_outer_connection();
        shape(&procedure)
    };

    assert_eq!(stripped("CWD"), "W");

    // A disconnect inside stays, with the connect that follows it.
    assert_eq!(stripped("CWDXCWD"), "WDXCW");

    // Without both ends nothing is taken.
    assert_eq!(stripped("CW"), "CW");
    assert_eq!(stripped("WD"), "WD");
    assert_eq!(stripped("CWR"), "CWR");
    assert_eq!(stripped("D"), "D");
}
