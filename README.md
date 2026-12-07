# zweidraehte

```
 o--.  .--.  .--o
     \/    \/
     /\    /\       z w e i d r a e h t e
 o--'  '--'  '--o
```

A KNX stack in Rust — *zwei Drähte*, "two wires", after the TP1
twisted pair — for both ends of the wire:

- the **device stack**, which a KNX device runs: a `no_std`,
  allocation-free core for bare-metal microcontrollers and embedded
  Linux, with reference firmware;
- the **client and programming engine**, which a PC runs to reach the
  bus and to commission devices: a management client with its
  connectors, a download engine that builds and loads a product's
  configuration from its `.knxprod` and the KNX Master Data, and project
  tooling on top of it.

Both share the protocol vocabulary, codecs and the transport state
machine in `zweidraehte-proto`. Apart from that they are independent:
the client does not run the device stack, and a device built on the
stack needs nothing from the client. The ETS tooling sits beside them: a
device declares its ETS product in the generator DSL, and the client
reads products, Master Data and keyrings through `zweidraehte-ets-files`.

This is a work in progress. Each half has parts that are solid and
tested, parts that are implemented without rigorous testing yet, and
known gaps; the status sections below say which is which.

- [Device stack](#device-stack)
- [Client and programming engine](#client-and-programming-engine)
- [ETS files and product tooling](#ets-files-and-product-tooling)

## Device stack

zweidraehte implements the full KNX device side (System B profile, plus
System 7 on TP1). Devices are composed at compile time: layers, medium
extensions, interface objects, and storage are all selected through
trait-level composition and monomorphized, no dynamic dispatch on the hot
path, no runtime registries, and features a device doesn't use contribute
zero code.

There is also `zweidraehte-microdevice`, a separate and much smaller
polling TP1 stack for fixed-map BCU-era hardware: one owner, a
cooperative `poll()` loop, flat EEPROM-backed tables, and no executor,
channels, or interface-object tower. It models BCU1, BCU2, and System 7
families, and shares protocol vocabulary, table codecs, state-machine
logic, ETS metadata, and application behaviour with the full stack while
keeping a deliberately different runtime architecture.

**Treat the micro stack as an experiment.** It exists because it was
interesting to find out how small a KNX device can get and how much of
the "generic" core really is generic. It is young, thinly tested
compared to the full stack, and has no production use behind it. Build
on it only if you are willing to debug it.

### Features

- Standard full-stack presets for System B TP1/RF/IP/IP-interface and
  their secure variants, plus System 7 TP1 plain/secure. Normal firmware
  implements the small `DeviceDefinition` input trait; advanced users can
  still implement the low-level `StackDefinition` directly.
- System B device profile (mask versions 07B0 TP1, 27B0 KNX-RF,
  57B0 KNX/IP); the TP1 + Data Secure core is validated by the
  in-repo conformance suite
- System 7 device profile, TP1 only (mask version 0705, with Data
  Secure as a composable profile module): compact fixed-map tables, the fixed
  absolute memory map, memory-mapped load controls, 16 authorization
  levels, and the ETS `ProductProcedure` download. **For a new custom
  device you normally want System B** — see "Which profile for a
  custom device?" in the [FAQ](#faq)
- Media / link layers: TP1 (TP-UART 1/2, NCN5120, E981.03), KNX-RF
  (SX1211, RF-Ready), KNXnet/IP (routing, tunneling server, discovery,
  device management, remote configuration), USB HID, and a composite
  KNX/IP↔TP1 link layer for building IP-interface products
- KNX Data Secure (Secure Application Layer, tool key management,
  group/P2P keys, sequence-number persistence) and KNX IP Secure: secure
  multicast routing with timer synchronisation, and secure unicast
  sessions over TCP for secure tunnelling and device management
- Synchronous NL/TL/AL layers driven by one async router loop with a
  compile-time dispatch table; link layers run as async tasks
  (embassy on embedded, std executors on Linux)
- Power-cut-safe storage in `zweidraehte-nv`: configuration as an
  append-only CRC log with guarded compaction on flash, or in
  double-buffered generation slots on FRAM, EEPROM and files; a
  wear-levelled key-value store; sequence-number, SIAT and IP Secure
  timer stores shared by the full and the micro stack
- Ultra-lightweight no-async TP1 stack for BCU1/BCU2 and fixed-map
  System 7 devices, with EEPROM tables parsed in place and bounded
  `heapless` outputs — **experimental**, see the note above
- Device provisioning tool (serial numbers, FDSKs, FDSK labels) via
  probe-rs

**Reference firmware** (in `firmware/`, a separate workspace)

- STM32G0: TP1 and KNX-RF light switches (plain and Data Secure),
  System 7 TP1 light switches (plain and Data Secure — same hardware
  and device definition as their System B siblings, different
  management model), a plain KNX-RF device, a Data Secure RF
  retransmitter, and — on the experimental micro stack — BCU2 and
  micro-System-7 light switches (plain and Data Secure)
- RP2040: KNX/IP light switches over W5500 Ethernet (plain and IP
  Secure), WiFi (Pico W), TP1, and a KNX/IP↔TP1 interface (tunneling
  server bridging Ethernet to the TP1 bus)
- Linux: KNX/IP light switches (plain and IP Secure) and a probe device
  for group objects wider than 14 octets

### Status

#### Works, conformance-tested

- **TP1 devices incl. KNX Data Secure**: the in-repo conformance
  suite (transport layer, management, load/run state machines, group
  objects, the Data Secure test plan) runs green against the DUT
  binaries.
- **KNX/IP core**: routing, discovery, device management,
  connectionless remote configuration.
- **System 7 TP1 (0705h) incl. KNX Data Secure**: all seven vendor
  conformance templates (group objects, network layer, transport
  layer, load and run state machines, management, TSSJ data security)
  run against the System 7 DUTs as they do against the System B ones —
  531 cases, all passing. ETS commissions the STM32G0 System 7
  firmware end to end over the `ProductProcedure` download, verified
  on hardware for the non-secure variant; the secure variant exchanges
  secure group telegrams with System B secure devices on real
  hardware, but a full ETS Data Secure download onto the 0705h mask is
  still unverified.
- **Storage layer**: the configuration stores, wear-levelled key-value
  store and sequence-number persistence run on the real hardware
  targets; the power-cut guarantees are tested against a mock flash
  that cuts power after a budget of writes.

#### Implemented, not rigorously tested yet

- **KNX/IP tunneling (server side)**: implemented and used by the
  demo devices, but not conformance-tested yet.
- **KNX IP Secure**: secure routing with timer sync, and the secure
  unicast session server. Coverage is unit tests, a socket-level suite,
  and the client's secure tunnelling, secure routing and secure device
  management cases, which run against the IP Secure DUT; well short of
  rigorous.
- **KNX-RF**: the codec is spec-verified (CRC/Manchester/framing
  against the standard's worked examples) and live reception from a
  certified transmitter decodes end-to-end; transmit and
  listen-before-talk are wired but the CCA thresholds and Tx-done
  detection still want bench calibration.
- **USB HID link layer**: functional, exercised by the `usb_test`
  utility rather than a test suite.
- **ip_interface link layer**: the composite KNX/IP↔TP1 bridge behind
  the IP-interface firmware — implemented, but untested so far.
- **`zweidraehte-microdevice`** (experimental throughout): BCU2 and
  micro-System-7 DUTs pass a smoke suite, the micro System 7 DUT shares
  the full stack's bus-observable System 7 contracts and runs the vendor
  network, transport, load-state, run-state and management templates. Its
  secure sibling passes all 172 selected cases from the AN158 and AN177 Data
  Security collections. The secure BCU2 composition separately passes 176
  applicable base-profile cases and all 172 selected Data Security cases,
  including `PID_IO_LIST`; the BCU2 DUT also completes client download/unload
  scenarios. That is real coverage, but far short of what the full stack gets:
  Group Objects and AN170 Group Object Diagnostics are not in the micro EITT
  profile, BCU1 has a DUT but no reference firmware, and nothing here has seen
  a certification lab.

### Known gaps

- **KNX/IP**: the tunneling client side of the link layer and discovery
  with multiple service containers are not implemented. Remote Logging
  (Part 6) and Object Server (Part 8) are out of scope.
- **Bus monitor mode is not implemented**: tunneling connections
  requesting the Busmonitor (or Raw) layer are rejected, and the USB
  interface has no busmonitor support either. The standalone `busmon`
  tool works around this by putting a TP-UART chip into monitor mode
  directly.
- **KNX-RF**: RF-Ready Standard frames only; no RF Multi, BiBat or LTE.
- **IP Secure mc_timer** survives power-off via a persisted watermark,
  not an RTC; cold-boot timer authenticity on a lonely segment takes
  up to ~17 s by design.
- **DPT coverage is thin**: only ~two dozen Data Point Types are
  implemented (the ones the demo devices need, e.g. 1.xxx switching,
  3.007 dimming, 5.001 scaling, 9.001 temperature, 17/18 scenes,
  232.600 RGB). Most of the catalogue is still missing.
- **Line couplers / routers** are not implemented yet — no coupler
  network layer with filter tables, and no KNX/IP router acting as a
  backbone/line coupler.
- **Profiles**: System B (07B0/27B0/57B0) and System 7 TP1 (0705,
  incl. Data Secure) are implemented by the full stack. The micro stack
  implements BCU1 0012h, BCU2 0020h/0021h/0025h, and System 7 0705h on
  TP1; plain and Data Secure BCU2 plus plain and Data Secure micro-System-7
  have reference firmware and DUT coverage. System 7 RF/IP siblings, System
  300, couplers/routers, and USB interface masks are not implemented.
- **Micro-stack maturity**: the micro-System-7 EITT profile does not yet run
  Group Objects or AN170 Group Object Diagnostics, and BCU1 has no firmware
  target. Plain and secure BCU2 plus secure micro-System-7 commissioning and
  application traffic have hardware smoke coverage, but no micro target has
  endurance or certification-lab time. Its
  application-parameter adapter, like the full stack's writable typed
  parameter table, also still relies on downloaded bytes containing
  valid Rust enum discriminants.
- **Embedded platform**: no reusable STM32 `Platform` impl, and Pico W
  WiFi credentials are compiled in from `WIFI_SSID`/`WIFI_PASS` rather
  than provisioned.

## Client and programming engine

The other side of the wire: what a PC runs to reach the bus and to
commission devices, in four layers.

- `zweidraehte-client` is the management client for Linux: connectors,
  group traffic, connected and connectionless device management, KNX
  Data Secure, and the bus side of a download.
- `zweidraehte-download` is the download engine. It reads the mask facts
  from independently selected KNX Master Data (`knx_master.xml`) and the
  product layout from an exact catalogue leaf of a stored `.knxprod`,
  builds what the device is to hold, and runs the load, unload and read
  tasks against the live device.
- `zweidraehte-project` holds the project: a small, human-editable
  `project.knx` language, separate credential and sequence/SIAT state
  stores, and a content-addressed local product-package store.
- `zweidraehte-commissioning` joins the three: it plans what each project
  device is to be loaded with, programs, compares and synchronises it
  over the client's bus, and journals the outcome. `knx-loader` and
  `knxproj-tui` are the operator's commands over it.

### Features

**Connections**

- KNX/IP tunnelling over UDP, and KNX IP Secure tunnelling over TCP
  with the user's credentials from an ETS keyring
- KNXnet/IP routing and KNX IP Secure routing (timer synchronisation,
  backbone key from the keyring)
- A KNXnet/IP device management connection to a KNX/IP device itself,
  plain or secure: the device is loaded as one device, over the cEMI
  transport layer
- USB interfaces speaking cEMI, including a passive bus monitor mode
- Discovery of KNXnet/IP servers and USB interfaces
- The tool's own USB interface as a device: its address, RF domain and
  programming mode are read and written through cEMI local management,
  and the bus sends from a new address at once. An interface without a
  programming button can be put into programming mode by the tool.

**Download engine**

- Management models from Master Data rather than a list of masks:
  BCU1, BCU2 (incl. the BCU-era specifics: RT1/RT2 table codings,
  diffed EEPROM writes, relocation under Dynamic Table Management, the
  no-load-state-machine direct path of mask 0012h), System 7 (BIM M112),
  System B and the property-based (System 300) table formats
- Couplers and routers (masks 09xx): router object, group filter
  tables, security proxy tables, line coupler slave processors, and the
  path's APDU length bounded by the couplers on it
- KNX/IP devices: IP configuration and IP Secure; a backbone key is
  never sent in a plain system broadcast
- KNX-RF: RF Ready and RF Multi (type sets, acknowledgement slots),
  retransmitters, slow resenders, RF domains; PL110 domains
- Individual address by programming button or serial number, with a
  check that the address is free and an optional move of the device
  that holds it
- Application downloads, full or partial (parameters, group
  communication, IP configuration), through the smallest procedure the
  product allows; products with a second application program
- Unload of the application or of everything, read, compare, device
  info, parameter read-back, restart and master reset
- KNX Data Secure commissioning: Security Mode, FDSK, tool key, key
  trials, device replacement, certificates entered at the prompt
- After a KNX/IP device's address and IP configuration, the rest of the
  load moves to a direct device management connection where the device
  offers one

**Project tooling**

- `knx-loader`: project setup (`init`, `import-product`, `add`), offline
  `check`/`status`, `address`, `load`, `program` (one device or every
  affected one), `read`, `compare`, `info`, `read-parameters`, `unload`,
  `reset`, secure state `sync`/`recover-state`, keyring import and
  export, RF Multi slot allocation, `interfaces` and `interface-address`
- `knxproj-tui`: a project and product editor with a virtual catalogue
  over the stored packages, parameters, object flags, group links and
  security, programming status per device, programming, unloading and
  device tasks, and an interface chooser that searches the network and
  the USB ports

### Status

- **Checked in a lab**: a separate lab loads the products of the KNX
  product catalogue on a device simulator and checks what the engine
  would send. In the latest run (December 2026) every checkable
  program came out as expected: 7029 network configurations, 7002
  application builds and 7002 unloads, plus 1035 coupler and router
  network configurations and 1026 coupler and router application
  builds and unloads. Not checkable: 534 programs that need a
  manufacturer plug-in, and 128 programs of masks without a download
  of their own.
- **Conformance DUTs**: the configuration runner downloads end to end
  into the full System 7, micro System 7, System B (TP1, KNX-RF 27B0
  plain and secure, KNX/IP 57B0 with Data Secure), BCU2 and BCU1 DUTs:
  the client generates each DUT's product file, reads it back,
  downloads, and verifies the device rewired. Secure first commissioning
  runs for System 7, System B, BCU2 0021h and micro System 7. The secure
  tunnelling, secure routing and secure device management connectors
  run against the IP Secure DUT.
- **Hardware**: an MDT System 7 push button over USB and tunnelling;
  BCU1, plain and secure BCU2, and plain and secure micro System 7
  targets. Coverage is specific to the products and connectors tried;
  see [Programming Real Devices](docs/DEVICE_PROGRAMMING.md). The local
  interface access and the device management connection have not met
  real hardware yet, and RF Multi has met no device.

### Known gaps

- **Plug-ins**: products that need a manufacturer plug-in, UI plug-in,
  data handler, external software or a system plug-in on every mask
  variant are refused, and VBScript parameter calculations are not run.
- **Products refused**: procedures that open with a Disconnect, System 7
  applications without an association table, modules with a conditional
  load procedure, and a second application program with parameters or
  objects of its own (no known product has one).
- **USB**: cEMI interfaces only (no EMI1/EMI2), and a USB interface's own
  application cannot be loaded: that needs the cEMI transport layer of a
  local connection, which the USB connector does not offer.
- **Direct connection**: a KNX/IP device managed under Data Secure stays
  on the bus connection the load started on.
- **Reconnection**: tunnels do not reconnect; a device management
  connection reopens for up to 60 s.
- **RF**: RF media couplers, the RF Multi interface's receive table and
  RF Multi commands are not built.

## ETS files and product tooling

- `zweidraehte-ets-files`: canonical ETS XML, normalized product data,
  lossless `.knxprod`/`.knxproj` editing, encrypted `.knxkeys`, Master
  Data, and multi-manufacturer project package generation
- An ETS product-definition DSL: devices declare their parameters,
  communication objects, and ETS UI pages in Rust macros, and a
  generator emits the matching MTXML/`.knxprod` files with signing
- Semantic MTXML comparison (`compare_programs`) for verifying
  generated product data against manufacturer references

The demo devices and the module test device generate importable
`.knxprod` packages; the MDT replication matches the vendor product on
communication objects and is verified with `compare_programs`. KNX
Information Model (`Semantics=`) annotations for ETS Smart Linking are
not emitted yet, and the MDT replication still has parameter and
page-layout differences against the vendor XML.

## Repository layout

```
crates/
  Shared
  zweidraehte-proto/         Protocol types (messages, encoding, addresses, DPTs, crypto)
  zweidraehte-util/          Small embedded utilities

  Device stack
  zweidraehte-device/        Full async-capable device stack (layers, link layers, BCUs)
  zweidraehte-microdevice/   Polling TP1 stack for BCU1/BCU2/System 7 (experimental)
  zweidraehte-device-macros/ Proc-macros (interface objects, service registry, extension state)
  zweidraehte-nv/            HAL-free non-volatile storage (config, KV, sequence, SIAT stores)
  zweidraehte-platform/      Platform abstraction (serial, sockets, Linux)
  zweidraehte-fdsk-label/    FDSK label codec with text and QR rendering

  Client and programming engine
  zweidraehte-client/        Management client (connectors, secure, bus side of a download)
  zweidraehte-download/      Download engine (Master Data profiles, builds, load/unload/read tasks)
  zweidraehte-project/       Host-only project grammar, keys, and mutable state
  zweidraehte-commissioning/ Project planning, programming, status and sync over the client

  ETS files and product tooling
  zweidraehte-ets/           Proc-macros for ETS parameter/com-object definitions
  zweidraehte-ets-model/     Stack-neutral ETS metadata emitted by those macros
  zweidraehte-ets-files/     ETS XML/product/project/archive/keyring/signing formats
  zweidraehte-knxprod/       Rust product-definition DSL + MTXML/.knxprod generator

examples/
  devices/                   Stack-neutral device/application definitions
  generators/                MTXML/.knxprod generator binaries
  support/                   Host-side demo support (JSON storage, mocks)

conformance/                 Hand-written, vendor-EITT, and download runners

tools/
  knxproj-tui/               Project/product TUI (parameters, object flags,
                             GA links, programming, interface chooser)
  knx-config/                Project-aware knx-loader (package import,
                             check/status/address/program/load/read/unload,
                             compare/info, keyring import/export, sync,
                             interfaces)
  compare-programs/          Semantic MTXML comparison
  bus-tools/                 busmon, tpuart, usb_test hardware utilities
  knx-provision/             Factory provisioning via probe-rs
  xtask/                     Workspace and conformance orchestration

firmware/                    Embedded targets (separate cargo workspace)
  common/                    Chip-agnostic crates (SX1211 KNX-RF driver, FM25L16B
                             FRAM, provisioning build support)
  stm32/                     STM32G0 devices + family HAL glue (incl. micro stack)
  rp2040/                    Raspberry Pi Pico devices + family HAL glue
  linux/                     Host-target KNX/IP device shells

docs/                        Architecture and reference documentation
```

## Getting started

The workspace pins a nightly toolchain via `rust-toolchain.toml`
(unstable const-trait features; see the comments in that file).
`rustup` picks it up automatically.

The device stack:

```bash
# Run the KNX/IP light switch device (host target). The network interface is
# auto-detected; name it with --interface <name|ip> or KNX_INTERFACE=<name|ip>
# when the host has several.
(cd firmware/linux/eth_light_switch && cargo run)

# Run the KNX conformance suite (long; accepts a name filter)
cargo xtask conformance handwritten [filter]

# Generate MTXML / .knxprod from a device definition
# (--knxprod needs a converter_key.xml — see "Signing key" below)
cargo run --bin gen_mtxml -- --knxprod

# Product database entries for the firmware devices (import into ETS)
cargo run --bin gen_light_switch_mtxml -- --knxprod   # the light-switch firmwares
cargo run --bin gen_ip_interface_mtxml -- --knxprod   # the KNX/IP<->TP1 interface

# Inspect a generated ApplicationProgram in editor-only TUI mode. This is not
# a durable product source for a live project.
cargo run -p knxproj-tui -- out/DerGeraet/M-00FA/ApplicationProgram1.mtxml
```

The client and programming engine:

```bash
# List the KNXnet/IP servers on the network and the USB interfaces plugged in.
cargo run --bin knx-loader -- interfaces

# Create a project, import a complete .knxprod and select a catalogue leaf.
# `add` asks when several leaves match; --catalog-item ID selects one exactly.
cargo run --bin knx-loader -- --project project.knx init
cargo run --bin knx-loader -- --project project.knx \
  add button /path/to/button.knxprod --address 1.1.10

# Once the project contains a device, configure and commission it.
cargo run --bin knx-loader -- --project project.knx --usb address button --program-ia
cargo run --bin knx-loader -- --project project.knx --usb load button
# A normal load uses the smallest safe mask procedure. Force the complete
# application procedure for recovery or comparison:
cargo run --bin knx-loader -- --project project.knx --usb load button --full
# Data Secure credentials come from keys.toml and/or a read-only ETS keyring.
# Import matching keyring entries once if keys.toml should be self-contained.
cargo run --bin knx-loader -- --project project.knx \
  --keyring project.knxkeys import-keyring
# Export the project credentials and device sequence observations again.
cargo run --bin knx-loader -- --project project.knx \
  --keyring-password "$KNX_KEYRING_PASSWORD" \
  export-keyring --out project-export.knxkeys
# project.knx must set `data_secure enabled` on every secured net member.
# The affected operation is explicitly project-wide.
cargo run --bin knx-loader -- --project project.knx --usb \
  --keyring project.knxkeys program --affected

# Other connections: a tunnel (-s), IP Secure tunnelling (--secure-tunnel),
# routing (--routing, --secure-routing), or a KNX/IP device itself over a
# device management connection; IA@ makes that one secure with the
# device's management password from the keyring.
cargo run --bin knx-loader -- --project project.knx \
  --device-management 192.168.1.20 program router

# A USB interface without a programming button: the tool puts it into
# programming mode itself when the load waits for the button.
cargo run --bin knx-loader -- --project project.knx --usb \
  --interface-programming-mode address usb-interface
# Or give the interface its own address directly, outside any project.
cargo run --bin knx-loader -- --usb interface-address 1.1.250
```

Do **not** run `cargo build --workspace` from the repo root and expect
it to cover the firmware! `firmware/` is its own workspace. Build
embedded binaries from their project directory so the per-project
`.cargo/config.toml` selects the right target:

```bash
cd firmware/stm32/g0_tp1_light_switch && cargo build
cd firmware/rp2040/wifi_light_switch && WIFI_SSID=x WIFI_PASS=y cargo build
```

### Conformance tests

`conformance/` contains a socket/shared-memory harness that drives
separate DUT executables through KNX conformance test cases (transport
layer, management, group objects, Data Secure, IP Secure, …).

Use the workspace task instead of invoking a runner directly. It first builds
every conformance runner and DUT in one Cargo invocation, then launches the
requested runner from that build. This prevents a freshly built runner from
silently spawning an older DUT binary.

```bash
# Hand-written Rust suites; trailing arguments filter suites or cases.
cargo xtask conformance handwritten [filter...]

# End-to-end configuration downloads through zweidraehte-commissioning.
cargo xtask conformance configuration [filter...]

# List and run committed EITT device profiles.
cargo xtask conformance profiles
export EITT_TEMPLATES=<dir with the KnxConformanceTestTemplate-*.xml files>
cargo xtask conformance eitt --profile full/tp1-systemb \
  [--template GroupObjects] [--list] [--realtime] [filter...]

# Build and run every binary with Cargo's release profile.
cargo xtask conformance --release handwritten [filter...]
```

Arguments after `handwritten`, `configuration`, or the EITT `--profile` are
forwarded to the underlying runner. Timing-sensitive waits are compressed
about 50× by default; pass `--realtime` to the selected runner to disable
that compression.

The raw `conformance-runner`, `conformance-eitt`, and
`conformance-configuration` binaries remain available for lower-level
debugging. Direct invocation does not rebuild their sibling DUT executables;
the caller must build every conformance binary with the same Cargo profile
first.

Do not run another Cargo command while a conformance suite is active. A build
can replace a DUT executable between respawns and hang the run.

### Signing key (`.knxprod` generation)

ETS only imports a `.knxprod` whose application program is signed. KNX
uses two RSA keys: the **certification** key, which signs officially
certified products, and the **converter** key, which ETS uses to sign
*converted legacy product definitions* (older formats migrated into the
current `.knxprod` schema). Our generator emits current-schema programs
and signs them with the converter key — that is what `--knxprod` uses.
The converter key's public modulus/exponent are embedded in the source;
its **private** components are not. Every signing call must explicitly
name a `converter_key.xml` file or supply a parsed `ConverterKey`; the
library never searches a working directory implicitly.

Project import does not run that signing path. It retains the compressed
source archive byte-for-byte and derives an unsigned local catalogue index
without writing merged XML. The index preserves declared Product/H2P
registration metadata but deliberately leaves its signatures and the directory
envelope unchecked. Re-signing modified certified content with the converter
key would create a different converted envelope, not preserve the vendor
certification.

That file is **not** in this repository. Without it, `--knxprod` fails
with `could not read the converter key file …`; plain MTXML generation
still works. Supply your own `converter_key.xml` in .NET `RSAKeyValue`
format:

```xml
<RSAKeyValue>
  <Modulus>…</Modulus><Exponent>AQAB</Exponent>
  <P>…</P><Q>…</Q><D>…</D>
  <DP>…</DP><DQ>…</DQ><InverseQ>…</InverseQ>
</RSAKeyValue>
```

Only `<P>`, `<Q>`, and `<D>` are read (the public parts are embedded and
the CRT values are recomputed), but a full key from any .NET RSA export
works as-is.

The converter key is not one you invent: it is a fixed key inside ETS's
signing library `Knx.Ets.XmlSigning.dll`, function
`Knx.Ets.XmlSigning.XmlSigning.GetConverterRsaKey()`. How you extract it
from there is left to you. The public modulus embedded in
[`keys.rs`](crates/zweidraehte-ets-files/src/signing/packaging/keys.rs) identifies
the correct key — whatever you obtain must match it, or ETS rejects the
signature.

Treat the resulting file like any private key: it stays local and
git-ignored, never committed.

### Working with product data

`gen_mdt_mtxml` + `compare_programs` reproduce a real manufacturer
device (MDT Push Button Lite) and diff the generated program against
its vendor XML. Manufacturer reference XML is licensed material and is
not distributed with this repository — supply your own copy to run the
comparison.

## Documentation

- [`CLIENT.md`](CLIENT.md) — the client: connectors, bus ownership,
  evaluated configuration, compilation, execution, project operations and
  build boundaries.
- [`docs/STACK_ARCHITECTURE.md`](docs/STACK_ARCHITECTURE.md) — design
  philosophy, core components, context traits, extensions/augments,
  storage. Read this first when touching stack internals.
- [`docs/DEVICE_DEFINITION.md`](docs/DEVICE_DEFINITION.md) — how to
  define a concrete device and wire it into `main`.
- [`docs/DSL_REFERENCE.md`](docs/DSL_REFERENCE.md) — the ETS DSL
  macros and the KNXPROD generation pipeline.
- [`docs/ETS_FILES.md`](docs/ETS_FILES.md) — ETS XML and package ownership,
  feature boundaries, normalized product data, archive preservation, project
  generation, keyrings, and signing.
- [`docs/DEVICE_PROGRAMMING.md`](docs/DEVICE_PROGRAMMING.md) —
  configuring real devices with project/key/state stores, affected batches,
  addressing, sequence recovery, the TUI, and loader.

## FAQ

**Why the name?**

Take one more-or-less public building with a KNX installation, add a
conference full of free-software nerds, and give it a weekend. Of course
somebody found the bus. Of course somebody hooked up to it. Of course the
lights, blinds, and heating had opinions for the rest of the conference.

When a janitor was told what had happened, he looked at the cable and summed
up KNX better than any spec document ever has, in the thickest Eastern
European accent:

"Zwei Drähte!? Ganze Haus spiel verrückt!" ("Two wires!? Whole house goes mad!")

That's where the name comes from.

**Is this affiliated with or certified by the KNX Association?**

No. I am not a member of the KNX Association and the stack is not certified.
The repository contains both hand-written transcriptions and a runner for
licensed vendor EITT XML templates. Those templates are not redistributed;
the current local template set runs against the System B and System 7 DUTs.
Access to the test material and passing it in our harness are useful evidence,
but neither is KNX Association certification.

**Is this stack compliant with the KNX Standard?**

Kind of — but not officially. The in-repo runners execute the hand-written
suite and the licensed vendor EITT XML templates against separate DUT
processes. Profiles document every not-applicable case and GUID-anchored
harness patch. Treat "conformance-tested" in this README as "passes those
suites in this harness", not as a certification claim.

**Do you offer services around this stack?**

Yes. Through Netrunner UG I offer development and consulting around the
stack: firmware for your KNX device built on zweidraehte, porting to your
hardware, ETS product definitions and `.knxprod` tooling, and KNX protocol
work in general (including Data Secure and IP Secure). Contact
Netrunner UG <info@netrunner.info>.

And: want to help me get this stack properly conformance-tested, EITT
access, KNX Association contacts, or a certification project to piggyback
on? Let's talk, I'm sure we can make a deal.

**Can I use this for a commercial product?**

Yes, in one of two ways: under the AGPL-3.0 if you can comply with it (its
copyleft covers network interaction, and a device shipping this stack must
offer its users the corresponding source), or under a commercial license
from Netrunner UG without those obligations — see
[LICENSING.md](LICENSING.md). Independently of the software license,
shipping a *certified* KNX device requires KNX Association membership and
certification testing of your product. Building on a stack that is written
against the conformance test specifications should reduce that effort, but
the stack itself is not certified and using it certifies nothing (see the
previous two questions).

**Which hardware do you recommend to get started?**

You don't need any: `cd firmware/linux/eth_light_switch && cargo run` puts a KNX/IP device on
your LAN that ETS can discover and program. The cheapest real hardware after
that is a Raspberry Pi Pico W (or a Pico with a W5500 Ethernet board) running
the KNX/IP firmware: still no KNX transceiver required. For the actual
twisted pair, the reference firmware targets an STM32G0 with a TP-UART-class
transceiver (TP-UART 2, NCN5120, or E981.03), matching
`firmware/stm32/g0_tp1_light_switch`.

Whichever firmware you flash, ETS needs the matching product database
entry: `cargo run --bin gen_light_switch_mtxml -- --knxprod` generates it
for the light-switch firmwares (`gen_ip_interface_mtxml` for the KNX/IP↔TP1
interface); the signed `.knxprod` lands under `out/<Device>/` and imports
straight into ETS.

Apart from that, a development board with replaceable physical-layer
interface modules (TP1, RF, IP) is in the works, but not done yet.

**Which profile for a custom device?**

**System B**, unless something forces your hand. It is the profile this
stack is built around: all three media (TP1, KNX-RF, KNX/IP), KNX Data
Secure and KNX IP Secure, the broadest medium support, and the default
full-stack presets. A new device you design yourself
has no reason to be anything else — the mask a product declares is your
choice as the manufacturer, and nothing in ETS rewards picking the
older family.

**System 7** (mask 0705h, TP1) is in the stack for two reasons: to keep
the core honest about being BCU-agnostic — a second family flushed out
the places where "generic" code had quietly grown System B assumptions
— and to support devices that have to match an existing System 7
installed base or toolchain. Reach for it when that constraint is real,
knowing what you give up here: TP1 only. The full System 7 DUT now runs
the same vendor template set as System B. What you get is a genuinely
different management model — compact fixed-map tables, a fixed absolute memory map, absolute-segment load
procedures, 16 authorization levels — commissioned by ETS through the
`ProductProcedure` download, with KNX Data Secure available as the
same composable profile module System B uses.

Practically, the two are the same amount of work to build a device on:
the STM32G0 System 7 light switch and its System B sibling share their
hardware shell and the identical `devices::light_switch` definition,
and differ only in the selected preset (`system_b::Tp1<Definition>` or
`system_7::Tp1<Definition, COT_ADDRESS>`; secure variants use
`SecureTp1`). One
detail leaks into device definitions: `#[ets(index = N)]` on
communication objects is a 0-based logical index, and the object number
ETS shows is `N` plus the family's start (System 7 numbers from 0,
System B from 1), so a shared definition works on both.

**`zweidraehte-microdevice`** is not a third profile so much as a side
quest: an experiment in how small a KNX device gets when you drop the
executor, the buffer pool and the interface-object tower, and let the
EEPROM image *be* the tables. It covers BCU1, BCU2 and fixed-map System 7
on TP1; plain profiles remain standard-frame-only, while the evidence-backed
secure BCU2 0021h profile opts into APDU-40 extended frames. Device code
owns one `Microdevice<F>` and polls it directly. It is much less tested than
the full stack, so
pick it for actual BCU-era hardware or a genuinely brutal RAM/flash
budget — and expect to get your hands dirty. Do not pick it merely as a
smaller API for a new System B product; it models different hardware and
management constraints.

**Does it interoperate with ETS?**

Yes, that's a core goal. The generated `.knxprod` packages import into ETS,
and ETS can discover, commission, and download devices running this stack
(individual address, parameters, group addresses, and diagnostics). The MDT
device replication is developed against real ETS project files to keep the
generator honest.

From the other side, the programming engine reads the same product files
and Master Data ETS reads, imports and exports ETS keyrings, and is
checked across the product catalogue in a separate lab (see the
[client status](#client-and-programming-engine)). It does not read or
write ETS projects (`.knxproj`) as its project format; `project.knx` is
its own.

## License

zweidraehte is dual-licensed, following the same model as Grafana:

- **[AGPL-3.0-only](LICENSE)** for everyone. Keep in mind that the
  AGPL's copyleft extends to network interaction and that devices
  shipping this stack must offer their users the corresponding source.
- **Commercial license** from Netrunner UG for proprietary products
  that cannot comply with the AGPL, contact <info@netrunner.info>.

See [LICENSING.md](LICENSING.md) for details.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).
The short version:

- Every contribution requires the [Netrunner UG Contributor License
  Agreement](CLA.md) (Apache-CLA-based; it keeps the dual licensing
  possible while you retain your copyright, and it promises that
  community contributions always stay open source). Accept it in your
  first merge request.
- Discuss non-trivial changes in an issue first.
- Keep the core `no_std`/allocation-free, follow the existing
  compile-time-composition patterns, and keep the conformance suite
  green.
