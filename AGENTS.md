# zweidraehte

## Mission

We are building a KNX device stack in Rust targeting both embedded
devices in a no_std, no-alloc environment and embedded Linux userspace
systems (and possibly more later).

The stack needs to be conformance compliant and generic enough so that
we can replace different layers and servers in the stack for different
use cases when building devices. It's best to stick to existing
patterns where applicable.

Two BCU families are implemented: **System B** (07B0 TP1 / 27B0 RF /
57B0 KNX/IP, with Data Secure and IP Secure) is the default for any new
device, and **System 7** (0705 TP1 only, with Data Secure as a
composable profile module) exists for devices that must match an
existing System 7 installed base — and as the second family that keeps
the "generic" core honest. Prefer System B unless asked otherwise.

Off to the side sits `zweidraehte-microdevice`, a separate polling stack
for BCU-era masks (BCU1 0012h, BCU2 0020h/0021h/0025h, System 7 0705h).
It is **experimental and lightly tested** — a for-fun exploration of how
small a KNX device can be, which incidentally keeps the shared protocol
code honest about family assumptions. It is not the answer to "which
stack should this new device use".

We are also working on a product definition XML generator: device
definitions in Rust macros (parameters, communication objects, dynamic
ETS pages) from which we generate the MTXML/`.knxprod` files that ETS
imports — one source of truth for firmware behaviour and the product
database entry. See "Product definition generator" below.

## Conformance testing

There are three runners. The first two drive the same DUT child processes
through `conformance/src/engine.rs` and differ only in where their telegram
steps come from. The third drives the same DUT family through the real client
download API rather than the step interpreter.

- **`conformance-runner`** runs the hand-written Rust transcriptions in
  `conformance/src/tests/`. The default System B run selects 584 cases;
  family-specific smoke suites run separately by name filter. This total
  includes registered comment-only placeholders; a passing count alone
  does not mean every case exercises the device. The module headers identify
  remaining gaps, and the EITT runner executes the vendor telegram steps.
- **`conformance-eitt`** runs a vendor EITT XML template directly. The
  group-object, network-layer, transport-layer, load/run-state-machine,
  management and data-security templates work so far; see below.
- **`conformance-configuration`** generates/loads product data through
  `zweidraehte-commissioning` and verifies complete configuration downloads for the
  System B, full System 7, micro System 7, and BCU2 fixtures, and the network
  load (domain, then address) of the plain and secure KNX-RF light switch and
  the Data Secure KNX/IP light switch.

Run the hand-written suite with
`cargo xtask conformance handwritten`.
Pass a test name, suite name, or a substring of either as the first
argument to run a subset. Do not truncate the output of a test run —
it can be long. The tests take a long while; if you need to inspect
the output, pipe it into a file once and grep that file instead of
re-running the suite. The xtask builds every conformance runner and DUT with
one Cargo profile before it launches the selected runner; use
`cargo xtask conformance --release handwritten` for a release run.

The step runners report selected cases as `Total Tests`, split into executed
(`Passed` + `Failed`) and `Blocked` by failed suite preparation. `Prep Failed`
counts suites whose preparation failed; `Cleanup Failed` counts suites whose
teardown failed. Either makes the run exit unsuccessfully, even if no case
executed. Case-level preparation or teardown errors count as failed cases.
EITT lists not-applicable cases and excluded collections with their reasons
during lowering; these are not selected cases.

The three runner binaries remain lower-level entry points. If invoking one
directly, first rebuild every conformance binary with the same Cargo profile:
`cargo build -p zweidraehte-conformance --bins` for debug or the same command
with `--release` for release.

**Do not run any other `cargo` command while a suite is running.** The
runner respawns DUT children from `target/<profile>/` during a test, and a
concurrent `cargo test`/`clippy`/`build` rewriting those binaries hangs
the run with no error.

### Running the vendor EITT XML templates

`conformance-eitt` executes a `KnxConformanceTestTemplate-*.xml` as-is.
The point is fidelity: hand-transcribing a template loses information
and then rots as the template is revised, and the resulting failures
look like stack bugs. Running the XML makes "are we current?" a matter
of pointing at a newer file.

The templates are licensed material and are **not** in the repository.
Point `EITT_TEMPLATES` at the directory holding them — on a machine
with EITT installed that is something like
`.../KNX/conformance/v44v03/v44v03/`. If they are absent, skip anything
involving `conformance-eitt` rather than hunting for them; the
hand-written suite is self-contained.

```bash
export EITT_TEMPLATES=<dir with the KnxConformanceTestTemplate-*.xml files>
cargo xtask conformance profiles
cargo xtask conformance eitt --profile full/tp1-systemb
```

That runs every template the profile lists, with the patches and
not-applicable cases each one needs. To run just one, name a substring
of its file name: `--template GroupObjects`.

Flags: `--list` lowers and prints what would run without touching a DUT
— the quickest way to see what a new template revision changed, since
it also prints the template version and its latest changelog line.
`--templates-dir` overrides `$EITT_TEMPLATES`. `--template` also
accepts a path, to run an XML the profile knows nothing about.
`--patch` adds a patch set on top of the profile's, and may be
repeated. `--realtime` disables the 50× fast mode. Trailing arguments
filter by suite or case name.

For stateful templates, `[template.ordered]` declares the dependency on the
original case order and requires a `why`. A filter then runs every applicable
case up to the last match, including earlier suites and collections. The
full System B and System 7 Data Security profiles use this: BDUT setup,
peer provisioning and counter changes live in ordinary XML cases. `--list`
labels the added cases as prerequisites; run totals include them. A case,
suite preparation or teardown failure blocks the remaining sequence. This
costs the preceding cases when debugging one case, but preserves its starting
state without copying setup telegrams or assuming that setup names capture
all dependencies. Templates without this declaration keep independent filtering.

Two things we commit, neither containing vendor test content:

- `conformance/profiles/{full,micro}/*.toml` — what the template cannot know about
  our device: the `#EDI` / `#BDUT` addresses (EITT takes these from its
  project settings, and they are declared nowhere in the XML), which
  medium we are, which DUT binary to drive, and a `[[template]]` entry
  per template naming its `collections`, its patch sets, and any cases
  that do not apply to us, each with a mandatory reason. Templates are
  referenced by file name, never by path, so the committed profile
  works on any machine.

  A device variant may `extends = "relative-profile.toml"`. Ordinary tables
  merge, scalar and ordinary array values replace, and `[[template]]` entries
  merge by `file`. `[[template.applicable]]` re-enables one inherited
  `not_applicable` case and requires a reason. Use this for a composition such
  as secure BCU2 that shares a base family but adds capabilities; do not copy
  the whole base profile.

  A `[[template]]` entry also carries the exceptions that hold for one
  template and not the others, each with its own mandatory reason:
  `[template.variables]` (the network-layer and transport-layer
  templates both call a group object `GO_ADDR` and mean different
  widths of object at different addresses), `[[template.command]]` (a
  comment-command policy — `@if±` is a no-op for the transport-layer
  template and load-bearing for the couplers), and
  `[template.tl_sequence]` (see below).

  **`collections` matters more than it looks.** A template's
  collections are often *alternatives*, not parts of one run: the
  group-object template ships a UINT1 and a UINT8 collection that use
  the same group addresses and each begin "the following sample
  application program shall be loaded into the BDUT". Only one such
  program can be loaded, so a device runs the collection matching the
  one it has — for us `collections = ["UINT1"]`. Leaving the selection
  empty runs every collection, which for that template means running
  eight cases against an object of the wrong width.
- `conformance/patches/{full,micro}/**/*.toml` — harness-specific
  edits anchored on the GUID that the template gives every telegram.
  A patch that `replace`s a telegram still lets it advance the
  TL-sequence recomputation — the frame happens either way, and
  dropping it from the bookkeeping mis-numbers everything after it in
  the same connection. `without_tl_sequence` sends the original
  anchored telegram but does not advance the counters; use it only
  when the DUT drops that frame before TL.
  The first level owns the implementation under test. `full/common/`
  means common only to the full-stack System B and System 7 fixtures;
  family directories hold narrower adaptations. Micro profiles own
  their patches separately, even where a small patch currently mirrors
  full-stack behavior, so changing one stack cannot silently change the
  other's conformance contract. Mostly the
  `trigger_read` / `trigger_write` kicks that 1.4.1.1 and 1.4.1.3 need
  because EITT assumes a BCU whose Group Object Server transmits by
  itself when the application sets the request flag; plus the two
  places where a template offers a choice the XML resolves the other
  way (transport layer 6.4.2.2 ships both 03/03/04 §5.4 transition
  styles) and where our DUT does something the template's reference
  System B DUT does not share with the reference device (a read-on-init
  scan after the association table loads).

An anchor GUID that no longer resolves is a **hard error**, not a
warning: that is the signal the template has been revised and whatever
the patch was compensating for needs re-checking.

The group-object, network-layer, transport-layer, load/run-state-machine,
management and TSSJ data-security templates run today, and all 531
lowered cases pass against the System B profile
(`conformance/profiles/full/tp1-systemb.toml`). All seven also run against
System 7 via `conformance/profiles/full/tp1-system7.toml` (531 cases, all
passing): same template files, with the family differences expressed as
profile variables (mask, serial, the EEPROM-based memory windows, the
absolute-allocation load record, the Application Program object at
index 3 because System 7 has no Group Object Table object, the Security
Interface Object at index 5 rather than 6) and four System 7 patch
sets. The six non-secure templates drive `conformance-dut-system7`; the
TSSJ data-security one drives `conformance-dut-system7-secure`, which
is the same fixture with Data Secure and the two extra augment-provided
objects the secure profile requires.

A third profile, `conformance/profiles/micro/tp1-system7.toml`, runs the
same seven templates against the polling micro stack's 0705h DUT. Its
371 applicable cases pass, with unsupported optional or missing services
accounted for in the profile; in particular, AN170 Group Object Diagnostics
remains a documented mandatory gap. Treat it as partial coverage of an
experimental stack, not as a second complete System 7 implementation.

The data-security template is the only overlap with a hand-written
suite rather than new device coverage; clearing it took harness
defects, device fixes and fixture patches in roughly equal measure, so
when a newer template revision fails, re-derive which of the three it
is rather than assuming.

### EITT template semantics worth knowing

These are not guessable from the XML and getting them wrong produces a
suite that passes while testing the wrong thing:

- **`TimeToNext` means different things per direction.** On an `OUT`
  telegram it is the window within which the frame must arrive — the
  expect timeout. On an `IN` telegram it is the gap before the *next*
  telegram is sent (manual §12.2.3.6).
- **Consecutive `OUT` telegrams with no gap are one block**, received
  in any order inside the window the *last* of them names (§12.2.3.6,
  "intervals below 0.2 seconds are treated as zero"). Timing them
  individually is not a smaller version of the same thing: transport
  layer 6.3.5.2 expects three retransmissions and a disconnect inside
  12.5 s, arriving about 3 s apart, and per-telegram windows fail the
  second one against the engine's 1 s default.
- **`Wait="yes"`** ("wait end time", §12.2.3.8) means the full
  `TimeToNext` elapses even after the telegram has been sent or
  received. The templates spell the flag `yes`/`y`/`no`/`n` in either
  case, and an unrecognised value is a hard error — reading one as
  "no" silently dropped 161 waits in the load-state-machine template.
- **The sequence numbers in `Data` need not be right.** EITT computes
  one for every management telegram before running a sequence, unless
  the telegram pins it with `TLSeqNum` (§12.2.3.14, §15.6), so what the
  XML carries is whatever its author last typed. Whether that matters
  is per template: the load-state-machine template's are demonstrably
  stale — 2.2.2 and 2.3.2 open identically and expect different
  acknowledgements — while the transport-layer template's are the
  subject of the test and its negative cases send deliberately wrong
  ones. `[template.tl_sequence]` in the profile decides, with a
  mandatory reason.
- **`Activate="no"`** disables a step. This is how a template offers
  alternatives — 1.4.1.6 ships both a connectionless and a
  connection-oriented restart, with one deactivated.
- **`Medium`** is `tp` or `rf`; 1.4.1.7 carries every invalid APCI
  twice, once per medium, and a TP1 device runs only the TP half.
- **`Comment/@Text` is a command language**, not prose (manual §13.3.5,
  catalogued in `KnxCommentCommandsScheme.xml`). `@[t` is documentation
  and accounts for the overwhelming majority, but `@[w` is a real wait
  and `@if±` / `@#` / `@@[sn` change what runs or what state exists.
  See `conformance/src/eitt/comment.rs`.
- **A case may scope itself out in its own `@[t` prose.** There is no
  attribute for it, so the only way to know is to read the text. Run
  state machines 2.2.2 says "Only applicable for devices complying with
  System 2/BCU2 profiles or mask versions 0300h and 2300h. For all other
  system profiles, this test does not apply as the initial state can not
  be provoked", and its preparation reaches that state by an exchange
  annotated "(only mask 0300h or 2300h, otherwise RUNSTATE_TERMINATED)".
  That is a `not_applicable` entry, not a stack bug and not something to
  patch around — quote the note as the `why`.
- **The medium comes from the interface, not from the frame.** EITT sets
  it per bus connection — "Depending on the media type setting, EITT
  selects the LL service code for sending telegrams to the bus … RF: all
  telegrams will be assumed to be of the extended frame type" — and a
  template names the interfaces it needs in `<Interfaces>`, stating each
  one's media type in prose for the operator. All seven templates we run
  declare none, so there is one connection and one medium; ours is the
  profile's `medium` key, which is the same thing in the same place.
  Couplers, USB, RF Multi and the routers do declare interfaces and
  switch between them with `@#`, which we do not implement.
- **`Medium` on a telegram is an either/or, and the only medium signal.**
  It was added for coupler tests, and every `rf` telegram in the
  templates we run has a `tp` twin in the same case — group objects
  1.4.1.7 carries 54 of each, transport layer 2.5 carries 29 — so a
  single-medium device runs one half. `RFInfo` / `RFInfoEval` /
  `RFSerial` / `LFN` are **not** a second signal: they are cEMI
  additional info (manual §12.12.1), they ride on a telegram
  independently of its bus, and the TP-RF coupler templates carry
  thousands of them alongside an explicit `Medium="tp"`. Inferring a
  medium from them is a rule EITT does not have; we had one, and its
  only effect was to drop the sole RF-attributed telegram in the
  run-state template — the T_Connect opening 2.3.1 — leaving that whole
  suite to run unconnected.
- **`Format="Hex"` on a `NumberField` is a display format, not an
  encoding.** Its `DefaultValue` is decimal. The management template
  settles it twice over: `OBJ_0_PROP_E0`, the property named for PID
  E0h, defaults to `224`, and its user-memory window is `32752..32767`,
  which is `7FF0h..7FFFh`. Read as hex the second does not even fit the
  16 bits the field declares.
- **The frame layout comes from the control byte, not from `FT`.** An
  extended frame spends two octets on the control field, so its TPCI is
  at octet 7 rather than 6 — and the management template has 28
  telegrams whose `FT` says `Normal` over an extended control byte. The
  octets are what the device parses.
- **A token is not an octet.** `#EDI` is one token and two octets,
  `#SER_NUM` is one token and six, so any field you want out of a `Data`
  string has to be found by walking widths, never by index —
  `conformance/src/eitt/frame.rs` is the one place that does it. Index
  arithmetic on tokens is not merely fragile, it is *plausibly* right
  for a long time: `3C 60 #EDI #BDUT_ADDR 18 03 F1` puts the TPCI in the
  sixth token, so a walk that assumed the standard layout and counted
  tokens agreed with a walk that did it properly on 96 of the
  data-security template's 142 sync telegrams. The other 46 write an
  address as two literal octets, which costs a token a variable does
  not, and those took the length octet for the TPCI.
- **Device-wide switches stay switched, and so does memory.** Verify
  mode (PID_DEVICE_CONTROL bit 2) is written on 39 times across the
  management template and never written off, so its "no Verify" cases
  inherit the mode from the "Verify" cases before them; EITT traces the
  unexpected `A_Memory_Response` and moves on, we hold a case to what it
  says. Likewise 2.10 computes its expectations from the factory memory
  pattern that collection 2.6-2.7 spends 29 cases overwriting. Both are
  the template assuming a bench where the operator reconfigures between
  collections, and both are patched rather than papered over.
- **A case may factory-reset the device and never put it back.** Data
  security 3.8.13.1 sends `A_Restart` with erase code 02h, which is the
  point of the case — `PID_TOOL_KEY` is meant to revert to FDSK — but it
  also wipes the application program and the Communication Object Table,
  and nothing downloads them again. Two collections later AN170 needs a
  loaded application for every one of its cases, and got a blank device:
  the operation-mode *writes* were refused because the application is
  not running (03/05/01 §4.4.1.1 requires load state Loaded and run
  state Running), while state *reads* still answered, so the negative
  cases all passed and only the positive ones failed. That asymmetry —
  every negative green, every positive red — is the signature of a
  device missing its application rather than a service being wrong.
  Restore at the collection boundary with a `full_reset` patch step,
  which returns the DUT to its conformance setup, and say which case wiped it.
- **A secure telegram carries its security in attributes, not in
  `Data`.** `Data` is the *plaintext* frame; `SecKey`, `SecType`, `TA`,
  `SBC`, `SeqNum` and the rest say how to protect it, and
  `conformance/src/eitt/secure.rs` turns them into the engine's
  parameters. Two of them are easy to misread: `SAL` decides whether a
  telegram is data, a sync request or a sync response, and `SeqNum` is
  `tool` on what we send against `table` on what we expect.
- **DUT-initiated sync needs state checks, not just successful injection.**
  The 3.4 template literals (10/20) do not track a live DUT's sending
  counter, despite its prose requiring an identical or higher value. A
  `sync_response` patch anchors on the paired IN response GUID and states
  the local offset from the captured request, the remote next counter,
  and independent expected sending/peer counters. The engine verifies
  those with a unicast SyncReq advertising zero: this reports both counters
  without advancing them, unlike a tool-key property read. The patch must
  target an active, paired response or lowering fails. Keep key, TA and SBC
  independent in each direction; 3.4.5 deliberately mismatches broadcast
  mode. Case 3.4.9 contradicts its broadcast procedure with SBC=service
  attributes; its documented patch explicitly corrects both directions and
  the expected request address. Do not infer that correction from raw SCF
  bytes or silently reinterpret every fixed sequence number as relative.
  `replace_data` changes only a telegram's Data and retains its security
  and timing attributes. Use it for address corrections such as 3.8.18.2's
  initial sync after changing the DUT IA; replacing that exchange with plain
  inject/expect steps would lose its secure wrapping.
- **Unsolicited-response rejection needs a usable peer and forward counters.**
  Data security 3.4.3 writes/checks SIAT peer 11F0 but sends from 1041;
  its remote zero/local 30 can also be below the live counters. The patch
  aligns the SIAT row with the sender, then `verify_unsolicited_sync_response`
  probes both counters, advertises each plus one, and requires both unchanged.
  Probes originate at the runner and advertise zero: they verify peer/key
  provisioning without creating a pending DUT request or advancing counters.
  This patch must target an active, unpaired IN response; making the DUT
  initiate a request would invalidate the case's premise.
- **A template that provisions keys does it by value.** The
  data-security template's preparation writes `PID_TOOL_KEY` with
  sixteen literal octets under FDSK, so the harness keys in
  `tests::security::variables` must be the ones in the template's own
  Security Configuration Table (`supportfiles/TSSJ_SCT.csv`) — otherwise
  the device ends up keyed one way, the runner expects the other, and
  every secure exchange after the preparation times out. Runner and DUT
  have to move together, along with the handful of hand-written tests
  that write key bytes literally.
- **`collections` and `skipped_collection` must together account for
  every collection a template declares.** Selecting any obliges the
  profile to say why it leaves the rest out, and a collection that is
  neither run nor explained stops the run — same bargain as the patch
  anchors, so a template that gains or renames one cannot quietly
  shrink the suite.

## Authoring conformance tests

### Suite-level preparation and teardown

`TestSuite` has two hooks for managing global DUT state around a suite:

- `.with_preparation(vec![...])` — steps run once before any test case
  in the suite. Use for non-trivial setup that all cases depend on
  (e.g. loading Security IO, seeding SIAT entries, initial SyncReq).
  If preparation fails, **all selected cases in the suite are blocked**.
  The runner counts them separately, records a suite-preparation failure,
  and exits unsuccessfully. A cascade of blocked suites usually traces
  back to a missing or misordered preparation step.
- `.with_teardown(vec![...])` — steps run once after all cases finish
  (pass or fail), including after failed preparation. Use to restore
  global DUT state so the next suite starts from a known baseline.
  Failures are counted separately from case results and fail the run. Every
  cleanup step is still attempted. A case's own teardown failure fails that
  case. In ordered templates, either failure blocks dependent cases.

When a test case mutates global DUT state, you have two choices:

1. **Self-contained**: undo the mutation at the end of the case so
   other cases (and suites) are unaffected. Pattern used in e.g.
   3.8.10.1 restoring the GK table entry.
2. **Suite teardown**: if the mutation can't be cleanly reverted per
   case (factory reset, tool key rotation under multiple branches,
   sync rate-limit consumption) put the restore in `with_teardown`.

Destructive operations that leave the DUT in a state the next suite
can't recover from (wiped address / association / group-key tables,
missing IA, etc.) should use `full_reset(timeout_ms)` in the suite
teardown. `TestStep::FullReset` kills the DUT, rewrites shared memory
with the factory-default snapshot, zeroes the sequence-number tail
region (so the respawned DUT starts with fresh seq counters rather
than inheriting stale ones from the previous run), respawns, and
drains ROI frames. Pair it with `wait(1500)` when the prior test
consumed a `S-A_Sync_Req` slot — the DUT's sync rate-limit timer is
wall-clock and survives the respawn.

### Timing, fast mode, and rate limits

The runner compresses inter-step waits by a default 50× via the
`KNX_TIME_DIVISOR` env var (the `--realtime` flag disables it).
`wait(ms)` calls scale accordingly.

DUT-side timing windows that tests depend on (TL ACK / connection
timeouts, `S-A_Sync_Req` rate limit) are scaled by the same divisor
inside the DUT when built with the `conformance` feature, so logical
ordering is preserved without burning real wall-clock. Both stacks read
it in one place (`zweidraehte_device::timing`,
`zweidraehte_microdevice::timing`); product builds see a constant 1 and
carry no divisor in their API. The sync
rate-limit window is 1 s per spec and scales to ~20 ms in fast mode;
tests between back-to-back syncs park `wait(1500)` which comfortably
clears the window in both fast and realtime runs.

## Product definition generator & MDT replication

To prove the ETS DSL has feature parity with real products, we
replicate an existing MDT device
(`examples/devices/src/mdt_push_button_lite.rs`): the parameters, the
enums, the comm objects, and the dynamic pages that select different
combinations of references and show/hide parameters and/or
communication objects based on the currently selected configuration.
After parity, we optimize the DSL for readability and quality of life.
Module definitions (reusable multi-channel blocks) are replicated
conceptually with a small test device
(`examples/devices/src/module_test_device.rs`).

**The manufacturer reference material is NOT in the repository.** The
vendor XML lives in a git-ignored local directory `manuf_tool_data/`
that only exists on machines with a private copy (licensed vendor
data). If present, the relevant files are:

- `manuf_tool_data/MDT_KP_BE_01_Push_Button_Lite_55_63_V14/M-0083/M-0083_A-009B-14-E59D.xml`
  — the MDT Push Button Lite reference that `mdt_push_button_lite.rs`
  replicates.
- `manuf_tool_data/VC-EASY-03_MDT_KP_V35/M-0083/M-0083_A-0070-35-1740.xml`
  — contains the module definitions the module test device mirrors.
- `manuf_tool_data/knx_project.xsd` — XSD schema for validating the
  XML.

If `manuf_tool_data/` is absent on this machine, generation still
works (`gen_mdt_mtxml` etc.); only comparison tasks against the vendor
XML are impossible. Skip them rather than hunting for the files, and
advise the user that — if they want the comparisons — they must create
`manuf_tool_data/` themselves and place the right XML files there
(extracted from the vendor `.knxprod` packages); we cannot deliver
these files as they are copyrighted. The same applies to the KNX
specification PDFs: `spec/` is a git-ignored local directory; consult
it when present, but don't expect it to exist.

Signing `.knxprod` packages needs the converter RSA private key, read
at runtime from a git-ignored `converter_key.xml` at the workspace
root (`.NET RSAKeyValue` format; see
`crates/zweidraehte-ets-files/src/signing/packaging/keys.rs`). The
library never discovers private key material implicitly: a caller must
name the file or pass a parsed `ConverterKey` at the signing boundary.
Never hardcode this key in source or commit the file. If it is absent,
`--knxprod` generation fails; the user must supply their own copy.

## Codebase Structure

### Workspace Overview

The project is organized as a Rust workspace with `crates/` for libraries,
`examples/` for device definitions and demo support code, `tools/` for
standalone applications, and `conformance/` for the conformance test
framework. `firmware/` holds the embedded targets in a separate workspace.

```
crates/
  zweidraehte-proto/         Shared KNX protocol types (messages, encoding, addresses, DPTs)
  zweidraehte-device/        Full KNX device stack (layers, objects, BCUs)
  zweidraehte-microdevice/   Polling TP1 stack (BCU1/BCU2/System 7) — experimental
  zweidraehte-device-macros/ Proc-macros for interface objects, service registries, extension state
  zweidraehte-platform/      Platform abstraction (serial, sockets, network)
  zweidraehte-ets/           Procedural macros for ETS parameter definitions
  zweidraehte-ets-model/     ETS metadata types the macros emit (proto-only deps)
  zweidraehte-ets-files/     ETS XML/product/project/archive/keyring/signing formats
  zweidraehte-knxprod/       Rust product-definition DSL + MTXML/.knxprod generator
  zweidraehte-client/        PC-side management client (tunnel/USB, secure, ETS-style download)
  zweidraehte-project/       Host-only project grammar, keys, state, journals and writer exclusion
  zweidraehte-commissioning/ Project planning, programming, status and sync over the client
  zweidraehte-util/          Shared utilities (button input, formatting, optional secret storage)
  zweidraehte-nv/            HAL-free NV seams, append log, config stores, KV store, Data Secure seq state

examples/
  devices/                 Device definitions only (light switch, IP interface,
                           demos-gated demo/replication devices) — no binaries
  generators/              MTXML/.knxprod generator binaries (gen_mtxml,
                           gen_mdt_mtxml, ...), one per device definition
  support/                 Host-side demo/test support (JSON storage,
                           keyboard/mock-context utilities)

conformance/               KNX conformance framework + three runners
                           (hand-written, vendor EITT XML, client downloads)

tools/
  knxproj-tui/             Project/product TUI (values, flags, links, programming)
  knx-config/              knx-dump (project skeleton) + project-aware loader
  knx-provision/           Device provisioning via probe-rs
  compare-programs/        Semantic MTXML comparison (generated vs. reference)
  bus-tools/               Hardware utilities: busmon, tpuart, usb_test
  xtask/                   Workspace and conformance orchestration

firmware/                  Device targets (separate workspace)
  common/                  Chip-agnostic: embedded-common, knxrf (SX1211
                           driver), dev-provisioning-build
  stm32/                   stm32/common (HAL glue) + STM32G0 devices
  rp2040/                  rp2040/common (HAL glue) + Pico devices
  linux/                   Host-target device shells (eth_light_switch,
                           eth_secure_light_switch)
```

### Coding style

- Don't assume std or even alloc in the core crates, we need to run on embedded devices
- Use blank lines generously to separate setup, reads, validation, state
  changes, and returns. Separate distinct operations inside loops and
  branches when that improves readability; follow the spacing in
  `crates/zweidraehte-nv/src/stores/config/byte_nv.rs`. Don't bunch phases into dense
  uninterrupted blocks.
- After changing an API consumed outside its crate, run `cargo test --workspace --no-run`; package-local tests do not compile reverse dependencies such as the conformance DUTs
- New public errors, options, reports and growing enums in `zweidraehte-client` and `zweidraehte-commissioning` are `#[non_exhaustive]`; give options a `Default` or a constructor. A type that must stay matchable says "Exhaustive by design" and why. Frontends branch on typed error kinds, never on message text
- **Preserve compile-time device composition.** In both device stacks, choices
  fixed by the device definition belong in generic parameters, associated
  types, const generics or zero-sized policy types. Carry them through helpers
  and shared proto code so the entire device path can be monomorphized.
  Do not replace them with runtime format/style enums, bool selectors, `dyn`
  providers or function pointers merely to simplify signatures or share code.
  Each device has one format per table and one transport style; retaining
  alternatives can cost flash, RAM and dispatch work on constrained targets.
  Shared implementations must preserve the caller's concrete policy type.
  Table contents, addresses, connection states and security mode remain live
  runtime data. RF Bidirectional Mode and the telegram's `Unidir` flag also
  change at runtime (03/02/05 §6.7); retain both RX and TX paths instead of
  introducing a fixed direction type. Host tools may select formats
  dynamically at their boundary.
  Review these invariants whenever extracting shared code; passing behavior
  tests alone does not prove that specialization survives. Follow the rationale,
  regression examples and review checklist in
  [Stack Architecture §1.2.1](docs/STACK_ARCHITECTURE.md#121-preserve-fixed-device-choices).
- If you see common patterns, implement new features using these patterns in case they fit instead of inventing new ones
- When generating packets, use the existing packet generation infrastructure in `zweidraehte_proto::messages`
- When parsing packets, use the existing packet parsing infrastructure in `zweidraehte_proto::messages`
- When using foreign parts from one of our local crates, add a use statement, don't litter the code with full paths of types

### Crates

#### 1. Protocol Crate (`crates/zweidraehte-proto`)
**Purpose**: Shared KNX protocol types used by both device stacks and (future) client implementations. Pure protocol — no device behavior.

Contains:
- `address.rs` - KNX addressing types (individual and group addresses)
- `dpt.rs` - Data Point Types (DPT) - KNX data encoding/decoding
- `access.rs` - Access control types (authorization levels)
- `messages/apdu/limits.rs` - Shared wire-format APDU limits
- `device.rs` - Device identification (MaskVersion, MaskFamily, DeviceDescriptor)
- `com_object.rs` - Group object descriptor coding (Table 87): `ComObjectType` (value field type) and `ComObjectFlags` (config flags + priority). Shared by the device stack (serves the tables) and the client (writes them); the device crate re-exports both.
- `pid.rs` - Standard interface-object Property IDs (the device crate re-exports this as `objects::interface::pid`)
- `properties.rs` - Interface object property definitions and access traits
- `error.rs` - Protocol error types
- `memory.rs` - Pure memory-region access policy (does one read/write fit a
  declared region, and is the legacy authorization sufficient) — the part
  every memory map shares, without owning storage
- `tables/` - Ownership-free views over the standardized table formats
  (`address.rs`, `association.rs`, `com_object.rs`), shared by the full
  stack's typed tables, the micro stack's flat EEPROM image, and the
  client's table writer
- `transport/` - The *pure* TL state machine (03/03/04 §5.4): the four
  styles as static transition tables, the event/action vocabulary, and
  `process_event`. No I/O, no timers — symmetric, so device stacks and the
  management client share it
- `crypto/` - KNX Data Secure / IP Secure primitives (AES-CCM, SCF,
  session keys)
- `usb_hid/` - KNX USB HID report framing
- `encoding/` - Low-level encoding
  - `cemi.rs` - Common EMI format for KNX messages
  - `tp1.rs` - TP1 physical layer encoding
- `messages/` - Message formatting and building
  - `knx.rs` - KNX message structures and ServiceType
  - `builder.rs` - Message construction utilities
  - `buffers/` - Storage-independent `MessageBuffer` trait and buffer errors
  - `apdu/` - Application layer PDU types (property, memory, device, auth,
    restart, load control, GO diagnostics, network parameters, secure).
    `load_control.rs` also carries the shared *pure* Realisation Type 1
    load-state transition table (incl. the optional `Unloading` /
    `LoadCompleting` wire states), so the full stack, the micro stack and
    the Security IO agree on transitions while keeping their own storage
    and side effects; property payload coding is shared the same way
  - `knxip/` - KNX/IP protocol messages (tunneling, discovery, routing, etc.)
- `util/` - Utility functions
  - `crc.rs` - CRC calculations
  - `packets/` - Packet parsing and buffer utilities
  - `dequeue.rs` - Queue operations

#### 2. Device Stack Crate (`crates/zweidraehte-device`)
**Purpose**: Core KNX device stack implementation. Depends on `zweidraehte-proto` and re-exports its modules for downstream convenience.

Key modules:
- `lib.rs` - Main stack entry point, defines core traits, re-exports proto modules
- `profile.rs` - normal-device authoring surface: `DeviceDefinition`, `DeviceHooks`, `NoDeviceHooks`
- `definition.rs` - low-level `StackDefinition` trait (resolved compile-time "bill of materials" and expert escape hatch)
- `router.rs` - Synchronous `Layer` trait and compile-time dispatch-table router
- `runner.rs` - Stack factory (`new()`) and router event loop
- `composition.rs` - Layer-stack builders (`PlainDeviceBuilder`, `PlainIpDeviceBuilder`, `SecureDeviceBuilder`, `SecureIpDeviceBuilder`)
- `context/` - Context-trait surface
  - `traits.rs` - Small single-responsibility context traits (buffer manager, APDU length, outbox, property service, address table, etc.)
  - `layer.rs` - `LayerContext<D>` (persistent shared runtime infrastructure, owned by `StackResources`)
  - `stack.rs` - `StackContext<'a, D>` (transient bundle assembled in `Runner::run`)
- `resources.rs` - `StackResources<D>` pre-allocated static storage; the definition selects `BUFFER_SIZE` and the `Buffers` pool type
- `stack_core.rs` - `StackCore<D>` (pub(crate) owned interior: state, platform, memory map, &layer_context)
- `state.rs` - `StackState`, `HasAuthorization`, `HasPersistence`, `HasExtensionState`, `HasSecurityMode`, `HasDiagnosticsContext`, `DiagnosticsView`, `ReadObjectError`/`UpdateObjectError`
- `forward.rs` - Trait-forwarding macros, crate-internal and BCU-agnostic: `forward_to_field!` (forwards a trait to a named field — `extension_state` on device state, `inner` on wrapper extensions) and `forward_device_state_traits!` (emits the standard 14-trait pure-delegation set for device-state wrapper newtypes; `StackState`/`DeviceModelNotifier` stay hand-written)
- `storage/` - `DeviceIdentity`, `SecureDeviceIdentity`, `SequenceNumberStorage`, `HasSeqStore`; `DeviceStorage` (the one capability the router and storage task drive) and `Storage<C, S, W>` with its aliases `ConfigStorage`, `SecureStorage`, and `SecureRoutingStorage` (adds an independent IP Secure mc_timer watermark slot; the secure-routing builder rejects a storage without one at compile time) in `definition.rs`; where a device puts each store in `placement.rs` (`Medium`, `Placement`, `Area`, the `storage_layout!` declaration with its overlap checks, and the compile-time-checked `open_*` functions); `NvConfig`, the write-through config backend over any `NvStore`, and its flash shape `ConfigLog`, a two-bank `FlashLog`, in `nv_config.rs`; the `zweidraehte-nv` seams and stores (`SectorIo`, `ByteIo`, `WearLeveledKv`, `SiatStore`, `PackedSeqStore`, `McTimerStore`, `ByteMcTimer`) re-exported once from `storage`; the storage task in `task.rs` (restart: erase, one flush, reset; compacts a config log under the `SaveGuard` when a flush wakes it — no periodic tick, a failed flush is retried only by the next flush)
- `prelude.rs` - One-stop re-exports for device authors (derive macros, core traits, common types)
- `memory.rs` - `MemoryMap` trait for `A_Memory_Read/Write` dispatch
- `buffers.rs` - Message buffer pool, allocation handles, sizing and headroom policy
- `config.rs` - Device-specific configuration macros (`knx_stack_config!`),
  RF APDU recommendation and re-exported APDU limits/buffer sizing
- `ets.rs` - ETS integration, parameter export, derive macro re-exports
- `ip.rs` - IP extension view traits (`IpStateView`, `HasIpExtensionState`, `HasRoutingMulticastRebind`, `HasAdditionalIas`, `IpSecureStateView`, `HasIpSecureView`), platform re-exports
- `actor.rs` - Lightweight request/response primitives (`Request<M, R>`, `ActorRequest`)
- `device_model.rs` - `DeviceModelNotifier` and device-model lifecycle
- `restart.rs` - Restart request types and erase codes
- `access_policy.rs` - Access-control policy helpers

Subdirectories:
- `layers/` - KNX protocol stack layers (all synchronous except link layers)
  - `network.rs` - Network layer (routing, hop count)
  - `transport/` - Transport layer connection management
    - `mod.rs` - `TransportLayer` (TL state machine per 03/03/04 §5.4)
    - `connection.rs` - Individual connections
    - `state_machine.rs` - Connection state tracking
    - `cemi.rs` - `CemiTransportLayer` wrapper (used by KNX/IP stacks as `(NL, CemiTL<TL>, AL)`)
  - `application/` - Application layer (`mod.rs` dispatches APCI codes)
  - `secure_application/` - Secure Application Layer wrapper (KNX Data Secure; wraps plain AL, decrypts/encrypts Secure Service APDUs)
  - `linklayers/` - Physical layer implementations (each runs as a separate async task, connected to the router via req/ind/conf channels)
    - `tpuart/` - TP-UART serial interface (bus access, state machine, busmon)
    - `knxip/` - KNX/IP routing, tunneling, discovery, device management
    - `usb/` - USB HID interface support
    - `ip_interface.rs` - Composite KNX/IP↔TP1 link layer for IP-interface products: tunneling server bridged to a TPUART bus (feature `ip-interface`)
    - `mock.rs` - Mock link layer for testing
- `objects/` - KNX interface objects
  - `comm.rs` - Communication objects (group objects), `ComObjects` trait
  - `interface/` - Interface object traits, `PropertyServiceHandler`, `InterfaceObjectAugment<D>`, standard objects, and `ObjectDispatcher` (`dispatcher.rs`): the family-neutral dispatcher of property services across a family's `BaseObjects` and the augment-contributed objects
  - `tables/` - Standard KNX tables (address table, app table, association table, CO table) with `Has*` accessor traits
- `bcus/` - Bus Control Units (BCU) device implementations
  - `system_b/` - System B BCU implementation (mask versions 07B0 / 57B0)
    - `mod.rs` - module wiring (`SystemBAlServices`/`SystemBSecureAlServices` discoverability aliases)
    - `device_state/` - `SystemBDeviceState`
    - `extensions/` - TP1, RF (+ retransmitter), IP, Security, OperationMode extensions and their augments; each pairs a plain `*State` struct (its `ExtensionState` + `ExtensionSections`, one `FACTORY` value per record) with a borrowing `*Augment<'a>`
    - `objects/` - `SystemBBaseObjects` (the six base objects) and the `SystemBObjects` alias for `ObjectDispatcher` over them
    - `storage.rs` - `SystemBStateInit`; re-exports the `ExtensionState` / `Extension` vocabulary
    - `memory_map.rs` - `SystemBMemoryMap`
    - `profiles.rs` - standard presets: `Tp1`, `Rf`, `Ip`, `IpInterface`, `SecureTp1`, `SecureRf`, `SecureRfRetransmitter`, `SecureIp`. They consume a small `DeviceDefinition` and own the correlated state, services, augments, interface objects, and layer builder
    - `definition.rs` - `SystemBStackDefinition` convenience supertrait plus the `system_b_standard_stack!` macro that emits the always-identical half of a `StackDefinition` impl (`Mem`, table sizes, `memory_layout()`, `TL_STYLE`, `FIRST_ASAP`, factories; optional `resources:`/`augments:` slots). The presets are built on it; conformance DUTs and unusual compositions still implement `StackDefinition` directly. `#[macro_export]`ed, so it is invoked as `zweidraehte_device::system_b_standard_stack!`
  - `system_7/` - System 7 BCU implementation, TP1 mask 0705 only. Same
    shape as `system_b/`
    (`System7StackDefinition` + `System7ProductLayout` supertraits,
    `system_7_standard_stack!`, `System7DeviceState`,
    `System7MemoryMap`, `config.rs`'s `system7_stack_config!`). Differs
    in the management model: a compact one-byte-length address table
    (`AddrTab8`, with the IA inside its blob at 4000h), the compact
    byte-coded association table implemented by `AssoTab8`, and the System 7 group
    object table at a compile-time product address, fixed absolute memory map
    with memory-mapped load controls (0104h/B6EAh), absolute-segment
    load procedures, 16 authorization levels, no Group Object Table
    interface object among the base objects (so AppProg sits at index 3),
    and communication objects numbered from 0
    (`StackDefinition::FIRST_ASAP`). KNX Data Secure composes onto it
    through the family-neutral `crate::security` module and the
    `SecureTp1` preset; a secure System 7
    device additionally carries `GroupObjectTableAugment` because the
    GO Diagnostics module requires OT 9 (06 Profiles §9.2.1.1.1.1) and
    the base objects have none. The Security IO lands at index 5 (System
    B: 6). Property dispatch is the same `ObjectDispatcher` as System B's;
    the family supplies only `System7BaseObjects`.
    **New devices should use System B** — System 7 is for matching an
    existing System 7 installed base, and buys nothing otherwise.
    Normal firmware selects `system_7::Tp1<C, COT_ADDRESS>` or
    `system_7::SecureTp1<C, COT_ADDRESS>`; the const address is a product
    layout fact that cannot be derived from the generic descriptor.

#### 2b. Microdevice Crate (`crates/zweidraehte-microdevice`)
**Purpose**: Ultra-lightweight, **no-async** TP1 device stack for BCU-era
management models — BCU1 0012h, BCU2 0020h/0021h/0025h, and System 7
0705h.

**Status: experimental.** This crate is an exploration — how small a KNX
device gets without an executor, and how much of the "generic" core is
genuinely family-neutral. It is young and thinly tested next to
`zweidraehte-device`: BCU1 has a DUT and selected EITT coverage but no
firmware target, the micro System 7 EITT profile omits Group Objects and AN170
Group Object Diagnostics, and none of it has certification-lab time. Do not
present it as
production-ready, do not let it dictate design in the full stack, and
prefer fixing the full stack when the two disagree unless the micro side
is demonstrably right. A deliberate sibling to
`zweidraehte-device`, not a layer on it: no embassy, no channels, no buffer
pool, no interface-object tower. One owner struct
(`Microdevice<F: MicroDeviceFamily>`) with a cooperative
`poll(PollInput, now_ms) -> PollOutput` runloop the main loop drives —
frames in, frames out, timer ticks in between; interrupts stop at a byte
ring outside the stack. The current plain BCU2/System-7 light-switch targets
are about 28–30 KiB flash and 1 KiB static RAM; their secure siblings are
about 72–74 KiB flash and 1 KiB static RAM, versus about 125–126 KiB `.text`
and 9 KiB `.bss` for the full-stack siblings on the same MCU family.

Key design points:
- **The EEPROM bytes ARE the tables**: each family owns one fixed-size flat
  image. BCU1/2 pointer-based and System 7 fixed-address tables are parsed
  in place on every lookup (`eeprom.rs`), so an `A_Memory_Write` is live
  immediately — no shadow table copy or sync-back.
- **Family seam** (`family.rs`, `MicroDeviceFamily`): DD0, TL style,
  authorization model, memory windows and access policy, table codings,
  interface-object property roster, and family load/run side effects. The
  generic core owns the runloop, group communication, TL/NL, and management
  dispatch. This remains deliberately compile-time and monomorphized; do not
  grow a parallel public capability-trait tower.
- Reuses `zweidraehte-proto`'s sync parts only: the TP1 standard-frame
  layout (`frame.rs` works on raw wire bytes — no `KnxMessageBuffer`),
  APDU/property/load-control vocabulary, pure load-state transitions,
  table codecs, and the transport state machine (`transport.rs` adds
  u32-millisecond deadlines). Native RF and KNX/IP frames are explicitly
  outside this stack's current boundary.
- App API is the classic BCU flag model (`co_flags.rs`): update /
  transmit-request bits in a RAM-flags array, values in page-0 RAM where
  the CO table's data pointers say.
- Family `device_def.rs` modules bake BCU2 and System 7 definitions into
  boot EEPROM images. The light-switch definitions derive their table rows
  from the same stack-neutral `#[ets_com_objects]` metadata used by the full
  stack and product generator.
- `link/tpuart.rs`: sync TPUART host-protocol driver (byte→frame
  assembly, immediate-ack decision, `U_L_Data*` transmission with echo /
  confirm tracking) for polling firmware; the conformance DUT feeds
  frames directly. Data Secure is a compile-time profile module: the BCU2 and
  System 7 aliases add their family-specific Security IO/Object roster and
  raise the frame capacity only when selected.
- Feature `std` adds the postcard `MicroSnapshot` used by the BCU2 and
  micro-System-7 DUTs. BCU2 has smoke plus complete client download/unload
  scenarios. Micro System 7 shares bus-observable smoke contracts with the
  full stack and runs the vendor Network, Transport, Load State Machine, Run
  State Machine, and Management templates. Its secure composition runs the
  172 selected cases from the AN158 and AN177 Data Security collections;
  Group Objects and AN170 remain outside its EITT profile.
- Firmware targets: `firmware/stm32/g0_tp1_bcu2_light_switch`, its secure
  sibling, `firmware/stm32/g0_tp1_micro_system7_light_switch`, and its secure
  sibling — bare-metal `cortex-m-rt` + `stm32-metapac`, polled UART, SysTick
  milliseconds, no embassy. All four snapshot their configuration after a
  restart or an IA write: the management record from
  `zweidraehte_microdevice::persist` (secure targets append their Security IO
  tables) in the page `micro-common`'s `config_page` frames, written through
  its raw-PAC internal-flash `SectorIo` (`RawFlash`). The secure targets also
  share its `KNXP` identity loader, entropy source and FRAM counter adapter.
- **Known soundness constraint**: application parameter bytes are still read
  into enum-bearing Rust types without validating every discriminant. Treat
  fixing the shared wire representation as correctness work, not cleanup.

#### 2c. Non-Volatile Storage Crate (`crates/zweidraehte-nv`)
**Purpose**: The persistence parts that know nothing about device stacks or
executors, shared by both stacks. `no_std`, synchronous, allocation-free;
depends on `heapless` and `zweidraehte-proto` (no default features, so no
embassy).

- `SectorIo` / `ByteIo` - the medium seams HAL adapters implement
  (re-exported by `zweidraehte_device::storage`)
- `AppendLog` - crash-safe variable-length record log over `SectorIo`:
  banks of whole sectors, header-last commit, `len`/`!len` record framing
  so a torn length is always detected, compaction via an owner snapshot
  closure. The module docs carry the format and the crash analysis
- `WearLeveledKv` + `KeyValueStore` + `Mirror` - the key/value view on the
  log that the flash shapes of the sequence and mc_timer stores use. Where a
  log lives (an `Area`, its `LogGeometry`, its magic) is decided by the
  device's `Placement` types and the core's `open_*` functions
- `stores/` - one module per kind of persisted data, each owning its magic,
  its key/value namespaces and its layout helpers (reached only through the
  module, e.g. `stores::sequence::MAGIC`, `stores::sequence::region_len`;
  the store types are also re-exported at the crate root). `stores` checks
  at compile time that every namespace is distinct.
  - `stores::config` (`"KNXC"`) - `sections`: `PersistentSections`, a
    state's configuration as numbered Record/Image sections with a layout
    fingerprint over the section list and a schema revision (the on-media
    format of the write-through config storage). The device crate adds
    `ExtensionSections`/`SectionBytes` and the `RecordWriter`/`RecordReader`
    cursors (`src/sections.rs`), the shared table sections 03–0B
    (`objects/tables/sections.rs`), and implements it for
    `SystemBDeviceState` and `System7DeviceState`. `NvStore` moves sections
    to and from a medium: `load` (apply at boot; blank/foreign/other-layout
    media boot `Fresh`), `persist(state, id, offset, len)` (the store reads
    the bytes from the state), `needs_compaction`/`compact`. `ByteNv` (byte
    media: fixed offsets, Records in two CRC'd slots, Images with a CRC; a
    torn Image resets) and `FlashLog` (flash: `[section][offset][bytes]`
    records on the `AppendLog`, log magic = layout fingerprint ^ "KNXC", one
    log record per Record so Records are atomic). Both have power-cut sweeps
    in `tests/nv_store.rs`. `SplitNv<A, B, R>` is an `NvStore` over two
    stores: a firmware `Routes` type lists the section ids the second store
    keeps, each store loads, snapshots and fingerprints only its own
    sections, and `compact` makes the whole state durable on both
    (`ByteNv::compact` rewrites every section). The device crate's
    `open_split_config` opens a log plus a byte image this way and checks at
    compile time (`check_routes`) that no control Record is routed away from
    its Image
  - `stores::sequence` (`"KNXR"`) - Data Secure sequence state (sending/tool
    counters + SIAT), implementing proto's `SequenceNumberStorage` +
    `SiatAccess` in two shapes: `SiatStore` (RAM mirror over a
    `KeyValueStore`, for flash) and `PackedSeqStore` (fixed packed layout
    served straight from a `ByteIo`, no mirror, for FRAM / shared memory /
    files). Every byte-medium user runs `PackedSeqStore`: full-stack FRAM
    boards, both stacks' conformance DUTs, the Linux shell, and the micro
    `FramStore` in `firmware/stm32/micro-common` (which passes a
    product-owned magic instead). `tests/siat.rs` runs one semantics suite
    against both shapes; a rule change must pass it on every medium
  - `stores::mc_timer` (`"KNXW"`) - `McTimerStore`, the KNX IP Secure
    mc_timer watermark as a store of its own, placed independently of the
    sequence state: `ByteMcTimer` (two CRC-protected slots on a `ByteIo`) or
    a one-key `WearLeveledKv` log
  - `stores::provisioning` (`"KNXP"`) - the factory record (serial, FDSK,
    MAC): its codec and `load`/`store` over `SectorIo` at the `Area` a
    firmware platform reserves for it (the last flash page/sector on the
    shipped boards). Firmware of both stacks and `knx-provision` share it;
    the device crate re-exports it as `zweidraehte_device::provisioning`
- feature `mock` - `mock::MockFlash` NOR model with a power-cut write
  budget; the device crate's backend tests use it as a dev-dependency

#### 3. Platform Crate (`crates/zweidraehte-platform`)
**Purpose**: Platform abstraction layer for different operating systems and hardware

Key modules:
- `lib.rs` - Platform abstraction interface
- `serialport.rs` - Serial port abstraction

Subdirectories:
- `address/` - Network address utilities
- `linux/` - Linux-specific implementations
  - Async serial port handling
  - UDP multicast socket handling (for KNX/IP routing)
  - Network interface address resolution

#### 4. Conformance Testing Crate (`conformance/`)
**Purpose**: KNX conformance test framework for validating stack compliance

Run with: `cargo xtask conformance handwritten [test_name_filter]`

The xtask rebuilds all DUT binaries (separate executables, one per family and
security level) with the runner's Cargo profile before starting the run.

Three runners over the same DUTs + engine, differing only in where the
test steps come from: `conformance-runner` (hand-written suites),
`conformance-eitt` (vendor EITT XML), and `conformance-configuration`
(the real `zweidraehte-client` library, driving actual downloads).

**The module tree is split by process, and the split is enforced.**
`harness/` is the parent, `dut/` is the child, `ipc/` is the wire
between them; everything else (`engine`, `tests/`, `eitt/`, `telegram`,
`logger`) is parent-side. The DUT children and the parent runners also
have a clean runtime split — the DUTs are embassy (they *are* the
device stack), the parent side is runtime-agnostic and the bins are
`#[tokio::main]`.

`dut/` sits behind the **`dut` cargo feature**, on by default. It is
the crate's only user of `zweidraehte-device`, `zweidraehte-knxprod`,
the ETS generator fixtures, and embassy, so

```bash
cargo check -p zweidraehte-conformance --no-default-features
```

builds the parent half plus `conformance-runner` and
`conformance-eitt` with none of those as *direct* dependencies — which
makes a parent-side `use zweidraehte_device::…` fail to resolve. The
parent still depends on `zweidraehte-ets-files` transitively/directly
through its client-facing work; file formats are host knowledge, while
device definitions are not. Run
it after touching anything in `harness/`, `engine.rs`, `tests/` or
`eitt/`. Transitive dependencies are not in the extern prelude, so the
device boundary holds regardless of what Cargo happens to build.

`conformance-configuration` carries `required-features = ["dut"]`: it
generates the DUT's product file to download, and what a device's
product data says is device knowledge.

**The parent never constructs device state.** It creates a zeroed
shared-memory region and, for `TestStep::FullReset`, zeroes it again;
the DUT reads a missing magic as blank flash and boots factory-fresh. That
is what keeps the SHM payload opaque on the parent side — don't reintroduce
a typed write there. The config region has two formats: the System B and
System 7 DUTs keep a `zweidraehte_nv::ByteNv` section image ("KNXC"),
flushed by the router before each response and loaded by `new()` (a core
`NvConfig` in `ConfigStorage` / `SecureStorage`). A blank region loads as
`Loaded::Fresh`; the DUT then runs its fixture's `configure()` (IA, tables,
loaded application, security keys), flushes, and on the secure DUTs seeds
the boot SIAT. A respawn restores everything from the region instead. The
micro DUTs keep their own postcard snapshot ("KNXS",
`dut::common::load_or_seed_snapshot`). The IP Secure DUT persists nothing
(`Storage = ()`) and runs its `configure()` on every boot.

Key modules:
- `lib.rs` - `TestStep` / `TestCase` / `TestSuite` / `TestVariable`
- `engine.rs` - Execution: time scaling, per-step dispatch, the
  suite/case/step loop and its tally. Shared by the two scripted
  runners, so they are directly comparable
- `telegram.rs` - Telegram template parsing and matching (`#VAR`,
  `#VAR.N`, `#VAR±N`, `??` and nibble wildcards)
- `logger.rs` - Test logging utilities
- `bin/runner.rs` - Hand-written suites: the registry and CLI
- `bin/eitt.rs` - Vendor EITT XML: CLI, load, lower, report
- `bin/configuration.rs` - Drives `zweidraehte-client` downloads
  against the full System 7, micro System 7, System B and BCU2 DUTs

Subdirectories:
- `ipc/` - the parent↔child wire; the only tree both halves compile,
  so nothing here may name a device type or assume an executor
  - `protocol.rs` - the message types (`RunnerMessage`, `DutMessage`),
    pure serde
  - `framing.rs` - length-prefixed postcard over the `UnixStream`
  - `shm.rs` - the mmap region that survives a DUT respawn. Generic
    over `T: Serialize`; the parent only ever creates or `blank()`s it
  - `ip_secure.rs` - the IP Secure DUT has neither socketpair nor SHM,
    so its contract is its Appendix A key material plus the env vars
    the harness spawns it with. Both sides need them, so neither owns
    them
- `harness/` - the parent side: drives the child, never is it
  - `lifecycle.rs` - `ChildLifecycle`: spawn / step / respawn /
    `full_reset`, and the unsolicited-frame buffer
  - `frame_source.rs` - captured frames and their provenance tags
  - `client_bridge.rs` - a `KnxConnector` over the DUT IPC, so the
    client library can drive a DUT (used by `configuration.rs`); it
    plays a TP1 interface, a KNX-RF interface on one domain, or a
    KNXnet/IP router on one routing multicast address; the last two reach
    a DUT outside their domain by system broadcast only
- `dut/` - the child side (feature `dut`); the real device stack, built
  as a firmware target would build it, over an IPC link layer
  - `common.rs` - plumbing every TP1 DUT binary shares: argv, the
    IPC-forwarding logger, `load_or_seed_snapshot`, erase-code
    dispatch, the exit sequence
  - `link.rs` - the DUT's end of the IPC socket: `IpcEndpoint` serves
    the step protocol for an `IpcPort`, and the KNX link layer over it is
    a `LinkLayerBuilder`, so the stack sits on it unmodified
  - `ip_transport.rs` - an `IpTransport` whose UDP sockets are the IPC
    socket, with multicast group membership, so a KNX/IP DUT runs the
    stack's own KNXnet/IP link layer (`DatagramPort`; datagram framing in
    `ipc/datagram.rs`)
  - `systemb_stack.rs` / `systemb_secure_stack.rs` /
    `system7_stack.rs` / `system7_secure_stack.rs` - the DUT stack
    fixtures, one per family and security level; each state has a
    factory-fresh `new()` and a `configure()` that installs the
    conformance setup on a blank medium
  - `bcu2_stack.rs` / `bcu2_product.rs` - the BCU2 (mask 0020h) DUT
    fixture: the `zweidraehte-microdevice` device definition, factory
    `MicroSnapshot`, and the MV-0020 product generator. Its binary
    (`bin/dut_bcu2.rs`) is a *blocking* main loop — no embassy in the
    process — which is the point: it proves the micro stack runs
    without an executor. Driven by the `bcu2_smoke` suite
    (`conformance-runner BCU2`) and the `conformance-configuration`
    BCU2 scenarios
  - `micro_system7_stack.rs` / `micro_system7_product.rs` - mask 0705h
    on the polling micro stack, including its fixed EEPROM image and
    generated product. `bin/dut_micro_system7.rs` is also blocking and
    executor-free; it is driven by the shared System 7 smoke contracts,
    client download scenarios, and `tp1-micro-system7.toml`
  - `fixture_common.rs` - family-neutral fixture vocabulary: the
    conformance application's constants (`CONFORMANCE_DD2`,
    `TestParameters`), the certification object, the shm sequence
    store and secure storage plumbing shared by all secure DUTs
  - `ip_secure_stack.rs` - the KNX IP Secure DUT fixture
  - `rf_light_switch_stack.rs` / `rf_light_switch_product.rs` - the
    shipping RF light switch on the System B `Rf` and `SecureRf`
    profiles over `IpcLinkLayerBuilder<Rf>` (`link.rs`'s `IpcMedium`
    passes RF telegrams through the stack's own `RfFraming`), and its
    generated MV-27B0 products. Binaries `bin/dut_systemb_rf.rs` and
    `bin/dut_systemb_rf_secure.rs` boot factory-fresh for the
    configuration runner's RF scenarios
  - `ip_light_switch_stack.rs` / `ip_light_switch_product.rs` - the
    shipping secure IP light switch on the `SecureIp` profile with plain
    routing over `IpcIpTransport`, and its MV-57B0 product with
    tool-managed IP configuration (`bin/dut_systemb_ip_data_secure.rs`).
    Data Secure is what makes its routing multicast address testable: a
    plain IP device is found by a domain broadcast, which a factory device
    on another group never hears
  - `system7_product.rs` / `system_b_product.rs` - generate each DUT's
    `.knxprod` product data in-process, for the download round-trip
- `tests/` - Hand-written test suites
  - `group_objects.rs` - Group object communication tests
  - `network_layer.rs` - Network layer conformance
  - `transport_layer_*.rs` - Transport layer tests (general, state machine, timing)
  - `load_state_machines.rs` - Application state loading
  - `run_state_machines.rs` - Application state execution
  - `management.rs` - Management operations
  - `security/`, `ip_secure/` - Data Security and KNX IP Secure
- `eitt/` - Running vendor EITT templates from their XML
  - `schema.rs` - serde mirror of the template XML
  - `comment.rs` - the `@`-command language in `Comment/@Text`
  - `profile.rs` - our device: addresses, medium, DUT, not-applicable cases
  - `patch.rs` - GUID-anchored harness edits over the vendor sequence
  - `lower.rs` - model + profile + patches → `Vec<TestSuite>`; every
    EITT semantic is decided here, with the reasoning next to it
- `profiles/`, `patches/` - the committed TOML for the above

#### 5. ETS Macros Crate (`crates/zweidraehte-ets`)
**Purpose**: Procedural macros for generating ETS parameter definitions.
The generated code references `zweidraehte-ets-model` (metadata) and —
for `#[ets_com_objects]`'s runtime half only — `zweidraehte-device`
(the runtime comm-object containers), so every macro consumer needs the
model crate as a direct dependency, and `ets_com_objects` declarations
additionally the device crate unless they gate the runtime half with
`runtime_cfg`.

Macros provided:
- `#[derive(EtsParams)]` - For parameter structs
  - Generates ETS_PARAMS and ETS_PARAMS_EXT constants
  - Supports enums, bitfields, unions
  - Attributes: `display`, `suffix`, `bits`, `bit_offset`, `enum_variants`, `union`, `hidden`
- `#[derive(EtsUnion)]` - For union parameter types (`#[repr(C, u8)]` enums)
  - Generates ETS_UNION_INFO and ETS_SELECTOR_VARIANTS
  - Creates discriminant enum for type-safe access
- `#[derive(EtsEnum)]` - For simple enums (`#[repr(u8)]`)
  - Generates ETS_VARIANTS constant for dropdown parameters
- `#[ets_com_objects]` - For communication object definitions
  (attribute macro; fields are declared with the object's
  factory-default proto DPT type — no `ComObject<...>` in source)
  - Always generates the Index enum and the ETS_COMM_OBJECTS /
    ETS_COMM_OBJECT_REFS metadata (model-crate types)
  - Generates the full-stack runtime container (`ComObject` fields with
    auto-sized multi-DPT storage, `ComObjects`/`ComObjectBusHook`
    impls); `runtime_cfg = "feature"` gates that half behind the
    declaring crate's feature, leaving a unit struct + metadata for
    device-stack-free builds (how `light_switch/comm_objs.rs` serves
    both the System B firmware and the micro table builders)
  - Supports multi-DPT objects with selector-based typed access
  - Attributes: `index`, `display`, `function`, `flags` (incl. the
    priority — spell `| LOW`), `selector_enum`,
    `initial` (non-default seed value in the generated `new()`)
  - Struct attrs: `bus_hook` (derived dispatch + hand-written
    `ComObjectBusHook`), `manual_impl` (hand-write both)

#### 5b. Device Macros Crate (`crates/zweidraehte-device-macros`)
**Purpose**: Proc-macros for KNX interface-object metadata and service-registry
wiring. Re-exported through `zweidraehte-device` (e.g.
`interface_object_augment` via `objects::interface`, `ServiceRegistry` via
`service`).

Macros provided:
- `#[interface_object(object_type = ...)]` - Rewrites a struct into an
  `InterfaceObject` impl with a `const PROPERTY_DESCRIPTORS` table, from
  per-field `#[io(...)]` annotations.
- `#[interface_object_augment(target_objects | additional_objects = [...])]` -
  Same DSL for `Augment<D>` impls; `target_objects` + `intercepts` adds PIDs to
  an existing object, `additional_objects` provides a new object. Supports
  `where_bounds(...)`.
- `#[derive(ServiceRegistry)]` - Derives `LayerRegistry<D>` / `Augment<D>` for a
  device's services struct by walking `#[service(handler | augment | flatten |
  lifecycle | channel)]` fields.

#### 5c. ETS Model Crate (`crates/zweidraehte-ets-model`)
**Purpose**: The ETS data model — the pure metadata vocabulary the macros
emit and the product generator consumes (`EtsParamDef`/`EtsParamDefExt`,
`EtsEnumVariant`, the union info types, `EtsCommObjectDef`/`RefDef`,
`HasDptInfo`, `EtsTranslation`, plus the `ets_virtual_params!` /
`ets_translations!` declarative macros). Depends on `zweidraehte-proto`
only, so device definitions and `zweidraehte-knxprod` carry the metadata
without dragging the device stack (or embassy) into their graphs.

It is also the **front door to the proc macros**: it re-exports
`ets_params`, `ets_union`, `EtsEnum`, `ets_com_objects`,
`ets_range_enum` from `zweidraehte-ets` (serde-style companion
pattern), so a definition author depends on this one crate. Device identification
(`DeviceDescriptor`, `MaskVersion`, `MaskFamily`) is protocol vocabulary
and is imported from `zweidraehte_proto::device`, not from here.

#### 6. ETS Files Crate (`crates/zweidraehte-ets-files`)
**Purpose**: Common host-side ownership of ETS XML documents, normalized
product data, editable product configuration, master data, `.knxprod` /
`.knxproj` archives, `.knxkeys`, and package signing. It is independent of the
Rust product-definition generator and the KNX bus client.

The crate has **no default features**. Base builds include schemas, canonical
XML, local master-data parsing, `runtime::Device`, immutable `ProductData`, and
project-document generation. Optional boundaries are `archives`, `signing`
(implies `archives`), `knxkeys`, `javascript`, and `master-data-download`; `test-fixtures`
exists only for downstream compiler tests. Do not enable RSA, ZIP, crypto, or
HTTP merely to parse loose MTXML.

Key modules:
- `schema/` - schema-version vocabulary, namespace parsing, and serde DTOs matching ApplicationProgram, Hardware, Catalogue,
  Baggage, master-data, and project XML. Product-store aliases remain accepted;
  canonical serialization emits the full schema spelling
- `xml.rs` - the single canonical serializer: UTF-8 declaration and two-space
  indentation. New ETS XML writers go through it
- `runtime/` - editable parameter/object state, dynamic condition traversal,
  translations, baggage, and format-neutral configuration layering.
  `runtime::Device` is product-configuration state and does not take master data.
  Untranslated instances share the selected product's lazy immutable program
  and lookup tables; values, visibility, bindings and expanded modules stay local.
  Translations derive private presentation from the original document.
  `EvaluatedProduct`'s resolved product retains the active module roster used
  for geometry (`ProductData::modules()`); client lowering takes it with
  `into_product()` instead of collecting it again.
  Its `parameter_overlays()` supplies ordered programming inputs, separate from
  authored settings; `procedure_selector(id)` resolves exact values and activity.
  Keep editor traversal/default selection here and byte encoding/conflict checks
  in the client. Derived overlays replace the first storage match for properties.
- `product.rs` - immutable normalized `ProductData` and
  `ManufacturerContent`: decoded segments, parameter/property locations,
  communication objects, fixups, security capacities, application identity,
  and load procedures. Installation-specific effective objects stay with the
  commissioning crate's `MaterializedDevice`; never mutate product facts
- `archive/` - `RawArchive` retains every path and payload, while
  `KnxprodArchive` / `KnxprojArchive` parse known entries on demand. Unknown
  entries survive edits byte-for-byte; a dirty signed directory must be
  re-signed. `product::SelectedProduct` retains the checked document, compilation
  metadata and hardware relation independently of archive support; commissioning
  products share that immutable selection. `product_loader` is the shared
  loose/multi-program selector used
  by low-level consumers and `knx-config`. `PackageArchive` shares the store's
  header-only index for standalone inspection. Its selected-product loader and
  `StoredPackage::load_product` bind AP1/AP2 relations and record bundled Master
  Data, which `master_data::MasterDataInstallation` may adopt;
  the TUI and client use that common format boundary. Reading/indexing needs
  `archives`; explicit store import still needs `signing`
- `project.rs` - `ProjectDefinition`, vector topology, device ID references,
  manufacturer validation, and `KnxprojBuilder`. It accepts one or more
  generated/imported `ManufacturerContent` bundles. This is ETS `.knxproj`;
  the custom `zweidraehte-project` format remains separate
- `keyring.rs` - encrypted `.knxkeys` parsing/export. Secret-bearing fields are
  private, zeroizing, exposed by borrowed accessors, and redacted in diagnostics
- `master_data.rs` - source selection, local parsing, and optional versioned
  download/cache; `MasterDataSource` lives in this module
- `signing/` - explicit caller-supplied `ConverterKey`, directory signatures,
  and shared package creation. Schema versions live in `schema`; old signing
  paths remain re-exports. Reading does not verify archive signatures

See `docs/ETS_FILES.md` before changing ownership or feature boundaries.

#### 6b. KNXPROD Generator Crate (`crates/zweidraehte-knxprod`)
**Purpose**: The Rust product-definition DSL and MTXML generator. It creates
ApplicationProgram, Hardware, and Catalogue content from device definitions.
It does not own schemas, parsing, normalized product data, ETS projects,
keyrings, signing algorithms, or archive containers.

With no features it is the authoring DSL and XML generator. `master-data`
enables the foundation's cached/downloaded `MasterDataSource` resolution;
`packaging` (default) enables signed `.knxprod` convenience methods and
delegates them to `zweidraehte-ets-files`. `KnxprodOutput` converts into
`ManufacturerContent`. Create `.knxproj` packages with the foundation's
`KnxprojBuilder`, not `KnxprodBuilder`.

Key modules:
- `generator/` - `KnxprodBuilder`, MTXML generation, Hardware/Catalogue
  generation, baggage, and package convenience delegation
- `definition/` - page-layout and reusable-module authoring DSLs

There are intentionally no blanket `schema`, `runtime`, `signing`, or project
compatibility exports from this crate. Consumers of ETS file data depend on
`zweidraehte-ets-files` directly.

#### 6c. Client Library Crate (`crates/zweidraehte-client`)
**Purpose**: PC-side KNX management client (the Falcon analogue) — the
counterpart to the device stack. Connects to a bus, issues group
traffic, and runs the 03/05/02 management procedures against remote
devices. `std` + tokio; product/master-data parsing comes from
`zweidraehte-ets-files`, never from the generator crate. Architecture and API
reference: `CLIENT.md` at the repo root.

Structure (concrete owners with a private bus driver):
- `bus/` - `KnxBus` (opened through `KnxBus::builder()`), `DeviceConnection`,
  `NetworkManagement`, framing and management services. One method per
  operation family, parameterised by `MemorySpace`/`WriteCheck`,
  `PropertyAddress` and `AddressTarget`/`Protection`; the private driver owns
  transport ordering and secure sequence state, using the shared protocol
  transport state machine.
- `connector/` - `KnxConnector` trait carrying raw cEMI, with IP
  tunneling and USB HID implementations; tunnel state sits beside its connector.
  `BusTarget` holds a built-in endpoint without clap; the builder opens it with an
  explicit `SecurityStore`. `cli` owns argument parsing and environment-variable policy.
  Its optional USB variant and dispatch arm stay together in `connector/target.rs`.
- `security/` - KNX Data Secure channels, runtime keyring matching, and sequence
  stores; generic `.knxkeys` parsing/export lives in `zweidraehte-ets-files`
- `bus/device_management.rs`, `bus/network_configuration.rs` (`download`
  feature) - `BusDeviceManagement` and `BusNetworkConfiguration`, the download
  crate's device services over a `KnxBus`.
- `project/` - `MaterializedDevice<Unkeyed>` (authored `SecurityIntent`), keyed
  into `MaterializedDevice<Keyed>` whose `provider_device()` feeds the download
  builder; one evaluation path on borrowing `ProjectPlanner`, per-device
  `ProjectTask` options on `ProgrammingBatchPlan`, per-part build digests for
  status (`build.rs`), and execution/persistence on the lock-owning
  `ProjectCommissioningSession`. `ProjectProgramming` owns its inputs and plan and
  is the only public batch execution path; it runs one download task (`Load`,
  `Unload`, …) per device through a `DeviceLink` and journals a
  `DeviceProgrammingRecord`. `ProjectOperation` owns
  bus lifetime, serial reconciliation and finalization. Frontends hear progress
  and make the load task's decisions through `ProgrammingObserver`.
  Status inputs and snapshots bind cached results to exact input revisions.
  `KeyringImportPlan` shares validated import policy across the CLI and TUI.

The client's empty default feature set provides KNX/IP/custom bus access and
Data Secure without ETS or project dependencies. `usb`, `download`,
`keyring`, `project` and `javascript` select optional capabilities. `project`
includes `download`, keyring import, ETS archives and project storage;
`download` alone adds only the load task's bus services. JavaScript is explicit.
`cli` includes USB/keyring arguments; `master-data-download` adds remote
catalog acquisition. Tools select their full feature
sets explicitly; see `CLIENT.md` for the matrix and error boundaries. Keep gates
on modules and re-exports, not scattered fields or methods, and test isolated
consumers to avoid workspace feature unification hiding dependencies.

`zweidraehte-project` keeps installation values, key metadata and commissioning
evidence available with `default-features = false`. Its `syntax` feature adds
authored parsing/rendering/validation; default-enabled `storage` includes syntax
and adds keys, journals and writer exclusion. Keep shared values free of those
optional dependencies and check feature isolation outside workspace unification.
Gate the `syntax` and `storage` modules and their root re-exports as a whole;
keep feature conditions out of individual imports, types, methods and tests.

The end-to-end test tier is `cargo xtask conformance configuration`.
See `CLIENT.md` for the ownership diagram and API examples.

#### 7. Device Definitions Crate (`examples/devices`, package `zweidraehte-devices`)
**Purpose**: Device definitions only — no binaries. The no_std definitions are
consumed by the firmware targets; the demo/replication definitions (feature
`demos`) by the generators and the Linux demo target. The library is named
`devices` so all consumers write `use devices::...`.

Modules:
- `light_switch/` - the shared 2-button light switch, split so both stacks
  serve one product: `params.rs`, `comm_objs.rs`, `layout.rs`,
  `translations.rs` and `behavior.rs` are stack-neutral (one
  `#[ets_com_objects]` declaration, one normalized button/application
  reducer), `full/` binds them to `zweidraehte-device`, `micro/` to
  `zweidraehte-microdevice`
- `ip_interface/` - no_std KNX/IP↔TP1 interface definition
- `mdt_push_button_lite.rs` - MDT Push Button Lite 55 replication (feature `demos`)
- `module_test_device.rs` - Module test device, 4-channel dimmer (feature `demos`)
- `system_b_demo.rs` - Demo System B device (feature `demos`)

Features: `full` gates the full-stack (embassy / `zweidraehte-device`)
modules — `light_switch/full/{app,easter_egg}`, `ip_interface`, the runtime
half of `comm_objs`, and `embassy-time`; `micro` gates
`light_switch/micro/{app,definition}` on
`zweidraehte-microdevice`. `demos` (a **default feature**, implying
`full`) adds the std demo/replication definitions so `cargo test -p
zweidraehte-devices` covers them. Firmware consumers use
`default-features = false` plus `full` or `micro`; the micro path is
embassy-free by construction.

#### 7b. Generators Crate (`examples/generators`, package `zweidraehte-generators`)
**Purpose**: MTXML/.knxprod generator binaries — thin glue between a device
definition and `KnxprodBuilder`. One binary per device, all in `src/bin/`.

Binaries (run with `cargo run --bin <name>`):
- `gen_mtxml` - Generate MTXML from the demo System B device definition
- `gen_light_switch_mtxml` / `gen_ip_interface_mtxml` - Firmware device MTXML
- `gen_mdt_mtxml` - Generate MDT device MTXML
- `gen_module_mtxml` - Generate module test device MTXML

#### 7c. Demo Support Crate (`examples/support`, package `zweidraehte-support`)
**Purpose**: Host-side (std/Linux) support code shared by the demo binaries
and hardware tools. The library is named `support`.

- `storage/` - Host persistence: `FileIdentity` (JSON identity file), the
  write-through config file (`open_config_nv`, `ByteNv` in a binary file,
  printed by `dump_config`), and the file-backed SIAT store
- `util/` - Helper utilities (keyboard input polling, mock stack context)

#### 7d. Hardware Tools Crate (`tools/bus-tools`)
Binaries (run with `cargo run --bin <name>`):
- `busmon` - Bus monitor utility
- `tpuart` - TPUART interface test
- `usb_test` - USB interface testing

#### 8. Firmware Workspace (`firmware/`)
**Purpose**: Device targets (separate workspace) — embedded MCU families plus
`linux/` for host-target device shells

**IMPORTANT**: The `firmware/` directory is a separate Cargo workspace. To
build embedded binaries, you must `cd` into the specific project directory
first. Each project has its own `.cargo/config.toml` that sets the correct
target (e.g., `thumbv6m-none-eabi` for the Pico W). Building with `-p <name>`
from the parent workspace or the `firmware/` directory will use the wrong
target and fail with confusing errors (e.g., missing `#[panic_handler]`,
invalid registers).

```bash
# Correct:
cd firmware/rp2040/wifi_light_switch && cargo build

# Wrong — uses host target, not thumbv6m-none-eabi:
cd firmware && cargo build -p pico_wifi_light_switch
```

Layout: `common/` holds chip-agnostic crates (`embedded-common`, the `knxrf`
SX1211 driver, `dev-provisioning-build`); `stm32/` and `rp2040/` each hold a
family `common/` HAL-glue crate plus the device projects. Directory names
drop the chip prefix (`stm32/g0_blink`, `rp2040/eth_light_switch`), package names keep it
(`stm32g0_blink`, `pico_eth_light_switch`). A non-default BCU family is
named between medium and role: `stm32/g0_tp1_system7_light_switch` is the
mask-0705h sibling of `stm32/g0_tp1_light_switch`, same hardware and
device definition, System 7 management model; its Data Secure crossing is
`stm32/g0_tp1_system7_secure_light_switch`. `stm32/g0_tp1_bcu2_light_switch`
is the mask-0020h sibling on the `zweidraehte-microdevice` stack — bare
metal `cortex-m-rt` + `stm32-metapac`, polled main loop, deliberately no
embassy anywhere. `stm32/g0_tp1_micro_system7_light_switch` runs the same
mask-0705h product and application through that polling stack, providing the
full/micro behavioral comparison on identical hardware. `linux/` holds host-target
device shells following the same `<medium>[_secure]_<role>` naming
(package prefix `linux_`); these build with a plain `cargo build` in the
project directory — no target override.

Notable devices:
- `linux/eth_light_switch/` (package `linux_eth_light_switch`) - Linux-hosted
  KNX/IP light switch
  - Runs the shared `devices::light_switch` definition over the read-only
    `LinuxIpPlatform` (UDP + TCP, routing + remote config, no tunnelling —
    feature set `KnxIpDeviceTcp`) with write-through config persistence
    (binary `light_switch_config.bin`; `cargo run -- --dump-config` prints
    it) and keyboard interaction
  - Run with: `cd firmware/linux/eth_light_switch && cargo run`
- `linux/eth_secure_light_switch/` (package `linux_eth_secure_light_switch`) -
  the secure sibling: same light switch with KNX IP Secure (secure multicast
  routing) + KNX Data Secure. Adds `GetrandomRng`, a `FileSecureIdentity`
  carrying the FDSK, and the file-backed sequence/SIAT store
  `support::storage::LinuxSiatStore` (`open_siat_store`; the host
  equivalent of the embedded seq store — `SecureIpDeviceBuilder` needs
  `HasSeqStore`). Its config file `secure_light_switch_config.bin` holds
  the keys unencrypted; `--dump-config` prints them.
  - Run with: `cd firmware/linux/eth_secure_light_switch && cargo run`
- `rp2040/wifi_light_switch/` (package `pico_wifi_light_switch`) - KNX/IP
  light switch device on Raspberry Pi Pico W
  - RP2040 + CYW43 WiFi, embassy async runtime
  - Uses `devices::light_switch` device definition
  - Build with: `cd firmware/rp2040/wifi_light_switch && WIFI_SSID=x WIFI_PASS=y cargo build`

### Documentation (`/docs`)

- `../CLIENT.md` - Client ownership, evaluated configuration, compilation,
  execution, project operations and build boundaries
- `STACK_ARCHITECTURE.md` - Full reference for the device stack's design
  philosophy, core components, and the context-trait surface. Covers
  the `DeviceDefinition` preset facade, low-level `StackDefinition`,
  router + `Layer` trait, `LayerContext` vs.
  `StackContext`, `Config`/`State`/`Resources`/`StateInit` vocabulary,
  extensions and augments, link layers, the separate micro-stack boundary,
  and a dispatch walk-through. Read this first when touching stack internals.
- `DEVICE_DEFINITION.md` - How to implement the small normal-device input
  trait, select a standard preset, add `DeviceHooks`, and wire it into `main`;
  direct `StackDefinition` is documented as the expert path.
- `DSL_REFERENCE.md` - Comprehensive reference for the ETS DSL macros:
  - `#[derive(EtsParams)]` - Parameter struct definitions
  - `#[derive(EtsEnum)]` - Simple enum dropdowns
  - `#[derive(EtsUnion)]` - Tagged union/variant parameters
  - `#[ets_com_objects]` - Communication object definitions
  - `ets_pages!` - Page layout macro for ETS UI structure
  - `define_module!` - Reusable module definitions for multi-channel devices
  - Conditional visibility (`when`/`choose` blocks), including whole
    channel tabs gated on a parameter
  - Text templates (`{{0}}`, `{{ArgName}}`)
- `ETS_FILES.md` - Host-side ETS format ownership: schemas and canonical XML,
  normalized/editable product models, feature boundaries, lossless archives,
  `.knxproj`, `.knxkeys`, master data, and explicit package signing
- `DEVICE_PROGRAMMING.md` - Configuring real devices with the project/key/state
  stores, addressing, affected batches, the TUI, sequence recovery, and loader.

### Architecture Layers

In the full stack, NL, TL, and AL are **synchronous** `Layer` implementations dispatched by
a single async router loop via a compile-time dispatch table keyed on
`ServiceType`. The link layer runs as a separate async task connected
to the router via three channels (req/ind/conf). KNX/IP stacks insert
a `CemiTransportLayer` wrapper between TL and the link layer. KNX Data
Secure swaps `ApplicationLayer` for `SecureApplicationLayer` (a wrapper
that decrypts incoming Secure Service APDUs and encrypts responses).

```
User code  ←─(ApplicationLayerService, ComObject events, restart)→  Application Layer
                                                                  (or SecureApplicationLayer wrapper)
                                      ↓ (Outbox + DispatchTable)
                                  Transport Layer
                                      ↓
                           (CemiTransportLayer wrapper — KNX/IP only)
                                      ↓
                                  Network Layer
                                      ↓ (req / ind / conf channels)
            Link Layer (async task: TPUART, KNX/IP, USB, ip_interface, Mock)
                                      ↓
                                  KNX wire
```

See `docs/STACK_ARCHITECTURE.md` for the full component / context-trait
reference. The micro stack does not use this router/channel architecture;
it owns a synchronous `Microdevice<F>::poll` loop and shares only pure
protocol/application components.

### Crate Dependency Graph

```
zweidraehte-proto          (no_std, pure protocol types)
  ├── zweidraehte-device   (no_std, device stack — re-exports proto)
  │     ├── conformance/
  │     ├── examples/devices
  │     ├── examples/support
  │     ├── tools/bus-tools
  │     └── firmware/*
  ├── zweidraehte-microdevice (no_std, polling BCU-era stack; experimental)
  │     ├── conformance/
  │     ├── examples/devices
  │     └── firmware/stm32/g0_tp1_{bcu2,micro_system7}_light_switch
  └── zweidraehte-client

zweidraehte-ets            (proc-macro, no runtime deps; generated code
  │                         references zweidraehte-ets-model, and for
  │                         ets_com_objects' runtime half also
  │                         zweidraehte-device)
  └── zweidraehte-ets-model

zweidraehte-ets-model      (no_std ETS metadata; deps: proto + the
  ├── zweidraehte-device   proc-macro crate it fronts)
  ├── zweidraehte-knxprod
  ├── examples/devices
  └── conformance/

zweidraehte-device-macros  (proc-macro, no runtime deps)
  └── zweidraehte-device

zweidraehte-ets-files      (std, ETS schemas/parsing/packages; deps: proto,
  │                         NOT the generator or device stack)
  ├── zweidraehte-knxprod
  ├── zweidraehte-client
  ├── tools/knxproj-tui
  ├── tools/knx-config
  ├── tools/compare-programs
  └── conformance/

zweidraehte-knxprod        (std, definition DSL + XML generation; deps:
  │                         proto + ets-model + ets-files,
  │                         NOT the device stack)
  ├── examples/devices     (feature "knxprod"/"demos")
  ├── examples/generators
  └── conformance/          (DUT product fixtures only)

zweidraehte-nv             (no_std NV seams, append log, seq state;
  │                         deps: heapless + proto)
  ├── zweidraehte-device   (re-exports the seams and stores)
  └── firmware/stm32/micro-common

zweidraehte-platform       (platform abstraction)
  ├── zweidraehte-proto
  └── zweidraehte-device
```

### ETS Integration Pipeline

```
Device Definition (macros)
    ↓
Parameter Metadata (EtsParams)
    ↓
Communication Objects (EtsComObjects)
    ↓
Page Layout Definition (EtsPageLayout)
    ↓
XML Generation (KnxprodBuilder)
    ↓
ManufacturerContent
    ↓
Canonical XML / package signing (zweidraehte-ets-files)
    ↓
MTXML/KNXPROD Files
```

### Key Design Patterns

- **Trait-Based Abstraction**: `Layer` trait for protocol layers, `ComObjects` trait for comm object access, `MemoryMap` trait for device memory, `LinkLayerBuilder` for pluggable link layers
- **State / Augment split**: every extension pairs a plain runtime `*State` struct with a separate borrowing `*Augment<'a>` (the augment holds `&'a State`, so writes reach the state's authoritative `Cell`/`RefCell`). TP1, RF, IP all follow this one shape.
- **The state is the configuration**: a runtime `*State` is the only form of a device's configuration. It persists itself as numbered sections (Records encoded with the `RecordWriter`/`RecordReader` cursors, byte Images for tables), each record with one factory value shared by `new`, the erase codes and the section reset. Fixtures that need a preconfigured device set it up through the state's setters on `Loaded::Fresh`.
- **Preset-oriented authoring**: ordinary full-stack firmware implements
  `DeviceDefinition` and selects a standard type such as
  `system_b::Tp1<C>` or `system_b::SecureIp<C>`. The preset owns correlated
  internals; direct `StackDefinition` remains the advanced escape hatch.
- **Application hooks after profile hooks**: `DeviceHooks` contributes only
  application-specific augments. `AugmentChain` appends them after the
  mandatory medium/security profile augments without making firmware spell
  the complete chain.
- **Internal forwarding**: `forward_to_field!` and
  `forward_device_state_traits!` generate mechanical state-trait delegation;
  firmware should not use them as an authoring API.
- **Platform Abstraction**: Platform crate abstracts OS-specific operations with features to enable/disable platform support
- **no_std Compatible**: Core stack works in both no_std embedded and std Linux environments
- **Proto/Device Split**: Pure protocol types in `zweidraehte-proto` can be shared with future client implementations without pulling in device stack logic

## ETS Product Parser & Viewer

### Purpose
Parse existing KNX ApplicationProgram MTXML files (like the MDT reference device) and render them in a TUI or web interface. This enables:
1. Verification of DSL-generated XML against real manufacturer XML
2. Interactive exploration of device configurations
3. Memory content generation matching ETS behavior

### Architecture

**Parser (`crates/zweidraehte-ets-files/src/runtime/parser.rs`)**:
- Uses the `schema/` types (already have serde Deserialize)
- Simple wrapper functions for parsing XML strings and files
- Accepts vendor product-store XML as well as schema-conformant MTXML,
  so converted BCU1/BCU2 and ETS6 products load

**Device Model (`crates/zweidraehte-ets-files/src/runtime/model.rs`)**:
- Runtime state: parameter values, object bindings, visibility
- Condition evaluation engine for choose/when blocks
- Visibility recomputation on parameter changes

**TUI Application (`knxproj-tui` crate)**:
- Built with ratatui and crossterm
- Tab navigation between channels
- Collapsible parameter blocks
- Custom widgets for enum dropdowns, number inputs
- Communication objects table view

**HTML Server (knxprod-html crate)** (future):
- axum web server with tera templates
- SSE for live visibility updates
- Form-based parameter editing

### Key Files
- `crates/zweidraehte-ets-files/src/runtime/parser.rs` - XML parsing functions
- `crates/zweidraehte-ets-files/src/runtime/model.rs` - Device model and condition evaluation
- `crates/zweidraehte-ets-files/src/archive/` - lossless package containers and typed views
- `tools/knxproj-tui/src/` - reusable project/product editors and TUI binary
- `knxprod-html/src/` - HTML server (future)

## Commands Reference

### Testing & Validation

**Run KNX Conformance Tests**

```bash
cargo xtask conformance handwritten [test_filter]
```
Runs KNX protocol conformance tests. Takes a long while to run. Prevent running them multiple times. If you need output, write it to a file to grep through later for what you are looking. Also pass an optional filter to run specific tests or test suites (e.g., `transport` to run only transport layer tests).

Do not run any other `cargo` command while it is going — the runner
respawns DUT children out of `target/<profile>/`, and a concurrent build
rewriting them hangs the run silently.

**Run a Vendor EITT Template**

```bash
export EITT_TEMPLATES=<dir with the KnxConformanceTestTemplate-*.xml files>
cargo xtask conformance eitt --profile full/tp1-systemb \
  [--template GroupObjects] [--list] [--realtime] [filter...]
```
Executes KNX conformance templates straight from EITT's XML instead of
hand-written transcriptions of them. The profile lists which templates
to run and what each needs — seven of them today.

The templates are licensed and are not in the repository — if
`EITT_TEMPLATES` is unset or they are absent on this machine, skip this
rather than looking for them. See "Conformance testing" above for what
the profile and patch files do and for the template semantics that are
easy to get wrong.

Use `cargo xtask conformance profiles` to list the committed profile
shorthands. Put `--release` before the runner name when needed, for example
`cargo xtask conformance --release eitt --profile full/tp1-systemb`.

Options:

- `--profile` - Device profile shorthand or TOML path, listing the templates
  to run.
- `--template` - Run one of them: a substring of a file name the
  profile lists, or a path to an XML it does not.
- `--templates-dir` - Overrides `$EITT_TEMPLATES`.
- `--list` - Lower and print what would run, without touching a DUT.
  Also prints the template version and its latest changelog entry, so
  this is the first thing to run against a newer template.
- `--patch` - Extra patch set TOML on top of the profile's; repeatable.
- `--realtime` - Spec-compliant timeouts instead of 50× fast mode.

**Measure Firmware Size**

```bash
cargo xtask size [target_filter] [--top N] [--update-baseline]
cargo xtask size --type-sizes <target_filter> [--min-bytes 128]
```
Builds a fixed set of firmware targets (STM32G0 plain/secure System B and
System 7, secure RF, RP2040 TP1 and KNX/IP) from their own directories via
`cargo bloat` and prints flash, `.text`, static RAM and the
`zweidraehte_device` share, each against `tools/xtask/size-baseline.json`.
Every target is measured at the committed `DEFMT_LOG` and at
`DEFMT_LOG=off` (separate target directory); the `log-off` rows are the
number to compare for refactors that do not touch logging. Record the delta
of size-motivated changes in the commit message and refresh the baseline in
the same commit. `--type-sizes` rebuilds one target with
`-Zprint-type-sizes` and lists the largest stack types and task futures.
Needs `cargo install cargo-bloat`. Do not run it while a conformance suite
is running.

**Compare MTXML Programs**
```bash
cargo run --bin compare_programs -- --reference <ref.xml> --generated <gen.xml> [OPTIONS]
```
Compares two KNX ApplicationProgram XML files for semantic equivalence. Used to verify DSL-generated XML against manufacturer reference XML.

Reports five sections: parameter definitions, communication objects,
references (per-placement overrides), Dynamic-section visibility, and the
default memory image. All are on by default. Everything is matched by
semantic key — parameters by memory location, objects by number, refs by
what they point at — because the ID strings differ between any two
programs by construction.

Options:
- `--strict` - Enable strict mode (compare ordering and ID structure)
- `--compare-ordering` - Compare element ordering
- `--compare-ids` - Compare ID correspondence structure
- `--no-text` - Skip text comparison
- `--no-visibility` - Skip Dynamic-section visibility comparison
- `--no-memory` - Skip memory layout comparison
- `--warn-missing` - Treat missing entities as warnings instead of errors

Example (needs the local `manuf_tool_data/` vendor files — see
"Product definition generator & MDT replication" above):
```bash
cargo run --bin compare_programs -- \
  --reference manuf_tool_data/MDT_KP_BE_01_Push_Button_Lite_55_63_V14/M-0083/M-0083_A-009B-14-E59D.xml \
  --generated MdtApplicationProgram1.mtxml
```

### XML Generation

**Generate Demo Device MTXML**
```bash
cargo run --bin gen_mtxml [--knxprod]
```
Generates MTXML files (ApplicationProgram1.mtxml, Hardware1.mtxml, Catalog1.mtxml) from the demo System B device definition. Use `--knxprod` to also generate a signed `.knxprod` package.

**Generate MDT Push Button Lite MTXML**
```bash
cargo run --bin gen_mdt_mtxml
```
Generates MTXML files from the MDT Push Button Lite device definition (`examples/devices/src/mdt_push_button_lite.rs`). Used for comparing against the real MDT reference XML.

**Generate Module Test Device MTXML**
```bash
cargo run --bin gen_module_mtxml
```
Generates MTXML files from the module test device definition (`examples/devices/src/module_test_device.rs`). Demonstrates KNX module support with a 4-channel dimmer device.

### Device Demos & Testing

**Run Light Switch Device (Linux host target)**
```bash
cd firmware/linux/eth_light_switch && cargo run          # plain KNX/IP
cd firmware/linux/eth_secure_light_switch && cargo run   # IP Secure + Data Secure
```
Runs the shared `light_switch` device stack on the host (firmware workspace).

The network interface is resolved at startup by
`support::util::resolve_knx_interface` (policy in
`zweidraehte_platform::InterfaceSelector`): `--interface <name|ip>` /
`KNX_INTERFACE=<name|ip>` if given, otherwise the only live,
multicast-capable, non-loopback interface, otherwise whichever one the
kernel routes `224.0.23.12` through. Several candidates and no route ⇒ a
listing and exit 1, never a panic. Both binaries print the choice and why.

**Run TPUART Interface Test**
```bash
cargo run --bin tpuart
```
Tests the TP-UART serial interface.

**Run Bus Monitor**
```bash
cargo run --bin busmon
```
Monitors KNX bus traffic.

**Run USB Interface Test**
```bash
cargo run --bin usb_test
```
Tests USB HID interface support.

### TUI Viewer

**Run the project/product TUI**
```bash
cargo run -p knxproj-tui -- <project.knx|mtxml|knxprod> [--device id] [-M knx_master.xml] [--language de-DE]
```
Interactive product-only mode opens MTXML/`.knxprod` in memory; the first save
or programming attempt creates a minimal one-device project and matching
key/state identity. Project mode retains parameters, object-wide flag
overrides, primary/additional GA memberships, credentials and mutable state.
`e` atomically saves, `K` opens masked project-key management, and `p` runs
the affected-device programming pipeline.

### Device configuration projects

`project.knx` is the human-authored topology and configuration. `keys.toml`
holds credentials, while `.zweidraehte/` contains the fsynced sequence/SIAT
journal, compact snapshot and session lock. See `docs/DEVICE_PROGRAMMING.md`.

**Dump a one-device project skeleton from a product file**
```bash
cargo run --bin knx-dump -- <mtxml-or-.knxprod> [-o project.knx]
```
Emits a commented single-device project with visible parameters and objects.

**Drive a real device (download / clean slate / dump)**
```bash
cargo run --bin knx-loader -- --project project.knx check
cargo run --bin knx-loader -- --project project.knx status
cargo run --bin knx-loader -- --project project.knx load <device> [--dry-run]
cargo run --bin knx-loader -- --project project.knx load --affected
cargo run --bin knx-loader -- --project project.knx read <device> --out DIR
cargo run --bin knx-loader -- --project project.knx unload <device> --application
cargo run --bin knx-loader -- --project project.knx unload <device> --all
cargo run --bin knx-loader -- --project project.knx sync
cargo run --bin knx-loader -- --project project.knx recover-state [--client-floor N]
```
`load --program-ia` is the explicit programming-button path. Other supported
families use serial assignment when available. A named operation touches only
that device; `--affected` without a device explicitly programs the global
stale set. Master data resolves from `--master-data`, `KNX_MASTER_DATA`, or
the on-disk cache/download.

Note: vendor-bundled ETS5-era `knx_master.xml` files (e.g. in `manuf_tool_data/` device dirs) do not parse; let the loader resolve current master data instead.
