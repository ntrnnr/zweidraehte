# Conformance tests

## Running a suite

Run these commands from the workspace root. The wrapper builds the runners
and device-under-test (DUT) binaries together before starting a suite.

| What to check | Command |
| --- | --- |
| Handwritten protocol cases | `cargo xtask conformance handwritten` |
| One handwritten suite or case | `cargo xtask conformance handwritten transport` |
| Downloads through the commissioning API | `cargo xtask conformance configuration` |
| Available EITT device profiles | `cargo xtask conformance profiles` |
| Cases selected for one EITT template | `cargo xtask conformance eitt --profile full/tp1-systemb --template GroupObjects --list` |
| All EITT templates for that profile | `cargo xtask conformance eitt --profile full/tp1-systemb` |

For EITT, set `EITT_TEMPLATES` to the local directory containing the licensed
XML files. The handwritten suites run independently. Some handwritten cases
are placeholders. Check their steps before treating a pass as evidence of
coverage.

For release binaries, put `--release` before the runner name. Let a suite
finish before running another Cargo command. The runner respawns DUTs during
tests and can hang if a concurrent build replaces one. Save the complete
output when diagnosing failures.

## Changing a runner or fixture

The [harness](src/harness) owns the child process. The [DUT](src/dut) owns
its device configuration and interprets its persistent state. On a full reset,
the parent stops the DUT, zeroes shared memory and respawns it. The DUT then
rebuilds its fixture from blank storage. Keep device types and executor
assumptions out of the [IPC contract](src/ipc). After changing the harness,
engine, handwritten cases or EITT reader, check that the parent still builds
without the default `dut` feature.

```sh
cargo check -p zweidraehte-conformance --no-default-features
```

Use `TestSuite::with_preparation` for state every case needs. A failed
preparation blocks the selected cases and fails the run. Undo case-local
changes in the case teardown. Use `with_teardown` for shared state. It runs
even after preparation fails and attempts every cleanup step. A case cleanup
failure fails the case. A suite cleanup failure is reported separately and
fails the run.

Use `full_reset` when a case erases the loaded application or leaves tables
or credentials that later suites cannot restore. The step runners normally
run at 50× speed. Use the runner’s `wait(ms)` for protocol delays so the DUT
and test use the same time scale. For example, `wait(1500)` clears the
one-second sync rate-limit window. Pass `--realtime` for unscaled timings.

## Selecting EITT cases

Each [profile](profiles/README.md) describes a concrete DUT, its medium and
addresses. Refer to templates by filename so a profile works across
installations. A variant can use `extends` to inherit a profile. Tables
merge, ordinary arrays replace the inherited array, and template entries
merge by filename. Use `[[template.applicable]]` with a reason when a
variant supports a case excluded by its base.

Collections can require different application programs. Select those that
match the loaded fixture and account for every omitted collection in
`skipped_collection`. Read the case description for mask restrictions
before classifying a failure. Record the reason for each `not_applicable`
case, command override and transport sequence policy in the profile.

Some templates provision the device in ordinary cases. Mark these
`[template.ordered]` and explain the dependency. A filtered run then
executes every applicable case through the last match. Use `--list` to see
prerequisites. A failed prerequisite blocks later cases. Other templates
allow independent filtering.

Keep [patches](patches/README.md) with the stack and family that need them.
Anchor telegram edits by GUID. A missing anchor fails the run so the edit
can be reviewed against the new template. Use `replace_data` to change the
frame bytes while retaining security and timing attributes. A replaced
telegram still participates in transport sequence tracking. Reserve
`without_tl_sequence` for a frame discarded before the transport layer.

## Interpreting EITT telegrams

- **Timing.** For an `IN` telegram, `TimeToNext` is the delay before the
  next telegram. For `OUT`, it is the receive window. Consecutive zero-gap
  `OUT` telegrams form one unordered block within the final telegram’s
  window (EITT manual §12.2.3.6). `Wait=yes` consumes the full interval
  even if the frame arrives early. `Activate=no` disables the step.
- **Transport sequence.** EITT can recompute sequence numbers unless
  `TLSeqNum` pins one. Load-state tests can contain stale numbers in
  `Data`. Transport tests can depend on deliberately out-of-sequence
  frames. Use the template’s `tl_sequence` policy when lowering them.
- **Medium and frame layout.** The profile sets the bus medium. An explicit
  telegram `Medium` selects the corresponding alternative. `RFInfo`,
  `RFSerial` and `LFN` carry additional information on either bus.
  Read the control byte to locate the TPCI. Walk the widths of variable
  tokens when locating fields. The [frame parser](src/eitt/frame.rs)
  handles both standard and extended layouts.
- **Fields and comments.** A numeric field’s `Format="Hex"` controls
  display. Parse its default value as decimal. Comments can encode waits,
  sequence calls, bus connection changes and security-table commands. Interpret
  them through the [comment parser](src/eitt/comment.rs) and the profile’s
  command policy.
- **Device state.** Verify mode, memory writes and factory resets carry into
  later cases. A factory reset can leave state reads working while writes
  that require a running application fail. If another collection assumes a
  freshly configured device, restore the fixture at that boundary and
  identify the case that changed it.
- **Data Secure.** `Data` contains plaintext. The [security reader](src/eitt/secure.rs)
  takes the service, keys and counters from the telegram attributes. When a
  template provisions a key by value, match the runner and DUT fixture to
  the template’s security configuration. Sync tests must check the resulting
  local and peer counters, including when a response should be rejected.
