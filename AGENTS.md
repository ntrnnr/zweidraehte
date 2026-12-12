# Working on zweidraehte

## Mission

We build Rust software for both sides of KNX commissioning. On the device,
the goal is a stack that follows the KNX specifications and runs on small
microcontrollers and embedded Linux systems. Device authors can select the
protocol layers and services their hardware needs. They describe parameters
and communication objects once in Rust so the firmware and its ETS product
entry agree on what each setting means.

On the host, the goal is to commission KNX devices from their manufacturers’
ETS product files. The download engine combines product data with the
installer’s project settings and runs the load procedure over the client’s
bus connection. We check device behavior with protocol conformance tests and
download behavior in a separate, private lab.

## Where to start

| What you’re changing | Where to read |
| --- | --- |
| Device firmware or stack internals | [DEVICE.md](DEVICE.md) introduces both stacks. [Stack architecture](docs/STACK_ARCHITECTURE.md) explains layer composition and ownership. |
| A device definition or its ETS product pages | The [device definition guide](docs/DEVICE_DEFINITION.md) covers firmware setup. The [ETS DSL reference](docs/DSL_REFERENCE.md) covers parameters, objects and pages. |
| Bus access, commissioning or the download engine | [CLIENT.md](CLIENT.md) identifies which crate owns each operation. [Device programming](docs/DEVICE_PROGRAMMING.md) follows the workflow from the project file to the device. |
| ETS packages or the inputs that determine programming status | The [ETS file guide](docs/ETS_FILES.md) covers archives, import and signing. [Product programming identity](docs/PRODUCT_FINGERPRINT.md) explains how commissioning detects changed inputs. |
| A test fixture or board target | The [conformance guide](conformance/README.md) covers the runners and EITT fixtures. The [firmware guide](firmware/README.md) lists targets and board setup. |

For a project overview, see the [README](README.md). For contribution and
commit conventions, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Device and protocol changes

- Start new devices on the full System B stack. Use full System 7 for
  compatibility with an existing System 7 installation. The experimental
  micro stack serves polling TP1 devices. Keep the two stacks independent.
- Keep embedded core crates usable without `std` or allocation. Device
  definitions choose the medium, table formats and transport policy at
  compile time. Carry those concrete types through shared helpers so the
  compiler can discard unused paths. Addresses, connection state and RF
  direction can change at runtime. See the [stack composition rules](docs/STACK_ARCHITECTURE.md#121-preserve-fixed-device-choices).
- Use `zweidraehte_proto::messages` to parse and generate packets. Cite the
  KNX document and section in code that implements a protocol rule, for
  example `03/03/04 §5.4`.
- Justify behavior by the KNX specification, Master Data or the product
  that shows it. Code, documentation and commit messages never name another
  tool or implementation as the model for ours, as in “as the reference
  does”. Describe the behavior itself.

## Rust style and public APIs

- Group statements by purpose. Leave a blank line when parsing gives way to
  validation, or when a branch finishes and the function resumes its main
  work. Keep a value and its immediate check together. Follow the spacing in
  [the byte-addressed configuration store](crates/zweidraehte-nv/src/stores/config/byte_nv.rs).
- Follow the surrounding crate’s patterns. Import types from sibling crates
  with `use` so their full paths do not obscure the code.
- In the client and commissioning crates, mark new public errors, options,
  reports and extensible enums `#[non_exhaustive]`. Give options a constructor
  or `Default`. For intentionally exhaustive types, document “Exhaustive by
  design” and the reason. Frontends match typed errors.
- Gate optional capabilities at module boundaries and their re-exports.
  Check feature isolation with a downstream consumer because a workspace
  build can enable features through another crate. See the
  [client and commissioning guide](CLIENT.md#cargo-features-and-dependency-limits).

## Choosing checks

- After changing an API used by another crate, run
  `cargo test --workspace --no-run` to compile its consumers.
- For protocol changes, add or extend conformance cases. Use
  `cargo xtask conformance handwritten` with a case or suite filter. For
  client-driven downloads, use `cargo xtask conformance configuration`.
  Run other Cargo commands before or after a suite since it respawns the
  same DUT binaries. Keep the full output for diagnosis.
- Build firmware from inside the affected target directory so Cargo finds
  its target and linker configuration. For size-motivated changes, run
  `cargo xtask size`, compare the `log-off` rows, record the delta in
  the commit message and update the baseline in that commit.
- When changing a store with multiple backends, run its shared behavior
  tests against each. For interrupted writes, use the existing
  [storage and power-cut tests](crates/zweidraehte-nv/src/tests).

## Local reference material

Licensed EITT templates, manufacturer XML under `manuf_tool_data/`, and
specifications under `spec/` are optional local inputs. If an input is
missing, skip the check that needs it and report which check was skipped.
Keep private signing keys out of Git and pass the converter key explicitly
when signing. See the [ETS signing guide](docs/ETS_FILES.md#ets-converter-signing-key).
