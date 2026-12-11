# Device Definition Guide

This document explains how to define, configure, and run a KNX device
using the zweidraehte stack. It covers the state model, extension state,
augments, persistence, and the full startup sequence.

## Overview

A device definition brings together:

1. **Device descriptor** — hardware identity, table capacities, mask version
2. **Application parameters** — ETS-configurable values (`#[ets_params]`)
3. **Communication objects** — group object definitions (`#[ets_com_objects]`)
4. **Extension** — medium-specific state + augmentation (IP config, retry count, etc.)
5. **Link layer** — physical transport (TPUART, KNX/IP, USB)

Normal firmware supplies these independent choices through
`DeviceDefinition` and selects a standard profile type such as
`system_b::Tp1<MyDefinition>`. The preset implements the low-level
`StackDefinition` bill of materials, including correlated state, services,
interface objects, augments, and layer composition. Implement
`StackDefinition` directly only when a standard preset cannot express the
device.

## State Model

### SystemBDeviceState

The [System B device state](../crates/zweidraehte-device/src/bcus/system_b/device_state/mod.rs)
owns the device identity, ETS-loaded tables, application parameters, group
objects and medium-specific extension state. Table sizes and the extension
type are compile-time parameters. The state’s persistence implementation
determines which values survive a restart.

The `D: StackDefinition` parameter provides `D::P` (parameters) and
`D::CO` (communication objects) as associated types, eliminating the
need for separate `P` and `CO` generic parameters.

The const generics for table sizes are derived from the `DeviceDescriptor`:

```rust
const DEVICE_DESCRIPTOR: DeviceDescriptor = DeviceDescriptor {
    mask_version: MaskVersion::SystemBKnxIp,
    manufacturer_id: 0x00FA,
    hardware_type: [0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
    application_id: 0x0100,
    application_version: 0x01,
    max_address_table_entries: 16,
    max_association_table_entries: 16,
    max_com_objects: 8,
    pei_type: 0,
};

const ADT_SIZE: usize = DEVICE_DESCRIPTOR.address_table_size();
const AST_SIZE: usize = DEVICE_DESCRIPTOR.association_table_size();
const COT_SIZE: usize = DEVICE_DESCRIPTOR.comm_object_table_size();
```

### Resolved State Types

These aliases explain the concrete state selected by the low-level stack.
Standard-preset users normally write
`type State = <MyStack as StackDefinition>::State` rather than selecting one
manually.

**KNX/IP devices** — use `IpDeviceState` parameterized on a `FeatureSet`
type (the same `F` used for the link layer builder). Tunneling capacity
and device capabilities (PID 68) are derived from `F` at compile time:

```rust
// Routing device (KnxIpDeviceUdp → no tunneling, routing + remote config)
type MyState = IpDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, MyStack, KnxIpDeviceUdp>;

// Tunneling interface (KnxIpInterfaceUdp<4> → 4 tunneling slots)
type MyState = IpDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, MyStack, KnxIpInterfaceUdp<4>>;
```

**TP1 devices:**

```rust
type MyState = Tp1SystemBDeviceState<ADT_SIZE, AST_SIZE, COT_SIZE, MyStack>;
```

Under the hood, `IpDeviceState` uses `IpExtensionFor<F>` as the extension
state, a type alias for `IpExtensionState<CAPS>` with the capability
bits derived from `F`:

```rust
pub type IpExtensionFor<F: FeatureSet> =
    IpExtensionState<{ F::KNXNETIP_DEVICE_CAPABILITIES }>;  // CAPS (PID 68)

pub type IpDeviceState<..., D: StackDefinition, F: FeatureSet> =
    SystemBDeviceState<..., D, IpExtensionFor<F>>;
```

Tunneling capacity is not part of `IpExtensionState`: devices that
serve tunneling connections compose `IpInterfaceExtension<N, CAPS>`
instead, which pairs `IpExtensionState<CAPS>` with a
`TunnellingExtension<N>` (the additional individual addresses live on
the latter). The low-level aliases `IpExtensionState<CAPS>` and
`IpSystemBDeviceState<..., CAPS>` still exist for cases where you need
explicit control over the const generics.

## Extensions

An extension contributes both **persistent state** and **interface
object augmentation** to the device. The `Extension<Platform>` trait
combines an `ExtensionState` (the persisted/runtime state) with a
recipe for producing the `Augment<D>` impl that exposes that state
on the wire.

### The Extension Trait

```rust
pub trait Extension<Platform = ()>: ExtensionState {
    /// The augment type this extension creates.
    type Augment<'a, D: StackDefinition>: Augment<D>
    where Self: 'a, Platform: 'a;

    /// Create the augment from this extension state and the platform.
    fn create_augment<'a, D: StackDefinition>(
        &'a self, platform: &'a Platform,
    ) -> Self::Augment<'a, D>
    where Platform: 'a;
}
```

Each extension declares what platform type it needs. `Platform` flows
from `StackDefinition::Platform` — the stack ensures compatibility.

### The ExtensionState Trait

`Extension` is a supertrait of `ExtensionState`, the extension's runtime
state:

```rust
/// Runtime form (with interior mutability) — the only form of the
/// configuration
pub trait ExtensionState: Sized {
    /// Construction inputs that are not configuration (the FDSK copy,
    /// …). Use `()` if the extension needs none.
    type Resources;
    /// A factory-fresh state.
    fn new(resources: Self::Resources) -> Self;
    /// Handle a master-reset erase code. Each extension decides per
    /// code what to clear (see [`EraseCode`](crate::restart::EraseCode)).
    /// Called from `SystemBDeviceState::factory_reset()` and
    /// `execute_reset()`.
    fn on_erase(&self, code: EraseCode);
}
```

`ExtensionState` is the runtime representation with `Cell`/`RefCell`
fields for interior mutability. It persists itself through
`ExtensionSections`: numbered sections, usually one Record encoded with
the `RecordWriter`/`RecordReader` cursors. Every section has a fixed id:
the stack's extensions take theirs from the registry in
`sections::ids`, and a device's own sections use ids from
`ids::APPLICATION_FIRST` (80h) up. Each record has one factory
value, which `new`, `on_erase` and the section reset share. `Resources` is
the construction-time bundle that is not configuration — typically `()`,
but secure extensions use it to receive the FDSK copy.

### Built-in Extensions

**`()` — no extension.** Only useful for test/mock scenarios.
Implements `Extension<()>` with `Augment = ()`.

**`Tp1ExtensionState`** — TP1 retry count (PID 52).
Implements `Extension<()>`; `create_augment` returns a separate
[`Tp1Augment<'a>`] that borrows `&'a Tp1ExtensionState`. Adds
PID\_MAX\_RETRY\_COUNT to the Device Object.

```rust
pub struct Tp1ExtensionState {
    max_retry_count: Cell<u8>, // 0x33 = 3 busy, 3 NAK retries
}
```

**`IpExtensionState<CAPS>`** — full IP configuration.
Implements `Extension<P>` for any `P: IpPlatform`. Creates an
`IpAugment<'a, P, CAPS>` that combines the persisted config with the
platform reference for IP property dispatch.

```rust
pub struct IpExtensionState<const CAPS: u16 = 0> {
    friendly_name: Cell<[u8; 30]>,        // PID 76
    configured_ip: Cell<Ipv4Addr>,        // PID 60
    configured_subnet: Cell<Ipv4Addr>,    // PID 61
    configured_gateway: Cell<Ipv4Addr>,   // PID 62
    ip_assignment_method: Cell<u8>,       // PID 55
    routing_multicast: Cell<Ipv4Addr>,    // PID 66
    ttl: Cell<u8>,                        // PID 67
    project_installation_id: Cell<u16>,   // PID 51
    // + runtime-only rebind channel for live IGMP re-joins
}
```

- `CAPS` — KNXnet/IP device capabilities bitfield (PID 68), compile-time
  constant derived from the link layer's `FeatureSet`

Tunneling state is separate: devices that serve tunneling connections
compose **`IpInterfaceExtension<N, CAPS>`**, which pairs
`IpExtensionState<CAPS>` with a `TunnellingExtension<N>` holding the
additional individual addresses (`N` = tunneling slot count).

You typically don't specify `CAPS` directly. Use `IpExtensionFor<F>`
(or `IpInterfaceExtensionFor<F>` for tunneling devices), which derives
it from a `FeatureSet` type. `IpAugmentFor<'a, P, F>` does the same
for the augment type (needed when spelling out `InterfaceObjects` for
devices with extra augments):

```rust
// These are equivalent:
type ES = IpExtensionFor<KnxIpDeviceUdp>;
type ES = IpExtensionState<0x0015>;  // CAPS=routing+devmgmt+remoteconfig
```

### One Extension State Per Device

Each device has exactly one extension state type. There is no tuple
composition for extension states — if a device needs multiple concerns
(e.g., IP config + custom persistent data), define a single struct that
contains both and implements `ExtensionState`, `ExtensionSections` and
`Extension` directly:

```rust
pub struct MyBridgeState {
    ip: IpFields,
    custom: Cell<u32>,
}

impl ExtensionState for MyBridgeState {
    type Resources = ();
    // ... implement new, on_erase
}

impl ExtensionSections for MyBridgeState {
    // ... the IP record and the custom record
}

impl<P: IpPlatform> Extension<P> for MyBridgeState {
    type Augment<'a, D: StackDefinition> = MyBridgeAugment<'a, P>
    where Self: 'a, P: 'a;

    fn create_augment<'a, D: StackDefinition>(&'a self, platform: &'a P) -> Self::Augment<'a, D>
    where P: 'a {
        MyBridgeAugment { state: self, platform }
    }
}
```

## Augments

Augments extend the device's interface objects. They can do two things:

1. **Add properties to existing objects** — e.g., add PID 52 (retry count)
   to the Device Object
2. **Provide entirely new interface objects** — e.g., provide the IP
   Parameter Object (Type 11) at index 6

### The Augment trait

```rust
//! crates/zweidraehte-device/src/service/traits.rs

pub trait Augment<D: StackDefinition> {
    fn additional_object_count(&self) -> u16 { 0 }
    fn additional_object_type_at(&self, _index: u16) -> Option<InterfaceObjectType> { None }
    fn get_property_descriptor(&self, _ot: InterfaceObjectType, _pid: u16) -> Option<PropertyDescriptor> { None }
    fn property_description_read(&self, _ctx: &ServiceCtx<'_, D>, …) -> Option<…> { None }
    fn property_value_read   (&self, _ctx: &ServiceCtx<'_, D>, …) -> Option<…> { None }
    fn property_value_write  (&self, _ctx: &ServiceCtx<'_, D>, …) -> Option<…> { None }
    fn function_property_command   (&self, _ctx: &ServiceCtx<'_, D>, …) -> Option<…> { None }
    fn function_property_state_read(&self, _ctx: &ServiceCtx<'_, D>, …) -> Option<…> { None }
}
```

All hook methods return `Option<…>` — returning `None` delegates to
the next augment in the chain or the base object.

### How Augments Relate to Extensions

For built-in mediums, the `Extension` trait handles augment creation
automatically. You don't construct medium-specific augments manually:

- **TP1**: `Tp1ExtensionState::create_augment` returns a `Tp1Augment<'a>`
  that holds `state: &'a Tp1ExtensionState`. Writes to property storage
  (e.g. PID 52 retry count) reach the same `Cell<u8>` the device state
  owns, via that borrow.
- **IP**: `IpExtensionState` produces an `IpAugment<'a, P, CAPS>`
  wrapper that bundles state + platform.

Both follow the same shape — a small augment struct borrowing the state
(and the platform, for IP).

For ergonomics, devices spell their `D::Augments<'a>` either as a
direct projection or as a `#[derive(ServiceRegistry)]` struct
(see "The Augment chain — `D::Augments<'a>`" below).

### Stateless extra augments

Stateless augments (no persistent state, no resources) just
implement `Augment<D>`:

```rust
#[derive(Debug, Clone, Copy, Default)]
pub struct EasterEggAugment;

impl<D: StackDefinition> Augment<D> for EasterEggAugment {
    fn function_property_command(
        &self,
        _ctx: &ServiceCtx<'_, D>,
        object_type: InterfaceObjectType,
        req: &FunctionPropertyRequest<'_>,
    ) -> Option<FunctionPropertyResult> {
        if object_type != InterfaceObjectType::Device || req.prop_id != 255 {
            return None;
        }
        Some(match req.service_data {
            b"knock knock" => FunctionPropertyResult::success_with_data(
                b"Who's there? ...a lost packet. Wrong subnet.",
            ),
            _ => FunctionPropertyResult::not_supported(),
        })
    }
}
```

For descriptor-table-driven augments (the common case where the
augment exposes a fixed list of PIDs), use the
`#[interface_object_augment]` attribute macro — it auto-generates
the `Augment<D>` impl from a small DSL.

### The Augment chain — `D::Augments<'a>`

Each device's complete augment set lives behind the
`D::Augments<'a>` GAT on `StackDefinition`. The IO container
borrows `&'a D::Augments<'a>` and routes every property hook
through the `Augment<D>` trait. There are three idiomatic
ways to spell `D::Augments<'a>`:

#### 1. Bare projection (no extras)

When the device only has the medium extension's augment:

```rust
type Augments<'a> = <Self::ES as Extension<Self::Platform>>::Augment<'a, Self>;

fn create_augments<'a>(state, platform, _lctx) -> Self::Augments<'a> {
    state.extension_state().create_augment::<Self>(platform)
}
```

#### 2. `#[derive(ServiceRegistry)]` struct

When the device adds extra augments alongside the medium's, give
each one a name and let the macro build the `Augment<D>`
impl:

```rust
#[derive(zweidraehte_device::service::ServiceRegistry)]
pub struct PicoTp1Augments<'a> {
    #[service(augment)] tp1:    Tp1Augment<'a>,
    #[service(augment)] easter: EasterEggAugment,
}

type Augments<'a> = PicoTp1Augments<'a>;

fn create_augments<'a>(state, platform, _lctx) -> Self::Augments<'a> {
    PicoTp1Augments {
        tp1:    state.extension_state().create_augment::<Self>(platform),
        easter: EasterEggAugment,
    }
}
```

The macro emits `Augment<D>` walking the fields
left-to-right: hooks chain via `or_else()` (first `Some` claims),
IO list counts sum, lifecycle delegates to each augment.

#### 3. `#[service(flatten)]` for nested composition

Useful when one chain wants to inherit another wholesale — for
example, sharing a "conformance extras" bundle across stacks:

```rust
#[derive(ServiceRegistry)]
pub struct ConformanceExtras<'a> {
    #[service(augment)] cert: CertificationObjectAugment,
    #[service(augment)] diag: DiagnosticsAugment<'a>,
}

#[derive(ServiceRegistry)]
pub struct SecureConformanceAugments<'a> {
    #[service(augment)] sec:    SecAugment<'a>,
    #[service(flatten)] extras: ConformanceExtras<'a>,
}
```

The outer `Augment<D>` impl walks `sec` first, then
delegates the rest of the chain into `extras`. `flatten` is
**augment-only** — it cannot be combined with `#[service(handler)]`
on the same struct because the const dispatch table can't route
through a flattened sub-table. The macro emits a clear
compile-time error if you try.

#### Composing legacy tuple shapes

The `()`, `(Head, Tail)`, and `&A` shapes also implement
`Augment<D>` directly (see
`crates/zweidraehte-device/src/service/registry.rs`), so legacy
tuple augment chains and the `<D::ES as Extension<…>>::Augment<'a,
D>` projection types all work without per-device migration to the
derive. Mix and match as suits the device.

## Persistence

### How State is Saved and Restored

Configuration persists **write-through**, as numbered persistent sections
of the device state:

```
SystemBDeviceState<..., ES>          (runtime, interior mutability)
        |
        | PersistentSections: each section's bytes, changed ranges
        v
NvConfig<store>                      (flushed by the router after a change)
        |
        | NvStore: ByteNv (file, FRAM, shared memory) / FlashLog (flash)
        v
Non-volatile medium ──── NvConfig::load at boot ───> the same state
```

- **At boot** `zweidraehte_device::new` creates the stack with a
  factory-fresh state and applies the durable sections before returning
  (`DeviceStorage::load`); `stack.loaded_at_boot()` says which
  happened. A blank medium, or one written by a firmware with another
  section layout, is formatted with the factory state. A medium the device
  cannot use is `new`'s error.
- **A firmware update** that changes a section's id, length or kind changes
  the layout fingerprint, and the device boots factory-fresh (there is no
  migration). The fingerprint cannot see a change of meaning at the same
  length, such as a reordered parameter block. Bump
  `DeviceDefinition::CONFIG_REVISION` (default 0) for such an update; the
  stack does the same for its own records with `sections::STACK_REVISION`.
- **On a change** (property write, memory write, load control, ...) the
  state marks itself dirty and the router flushes before the response
  leaves the device: the changed byte ranges of the Image sections, and
  every Record whose bytes differ from the durable copy.
- **On a restart** the storage task applies the erase code, flushes once,
  and then resets the device (also when that flush fails: the failure is
  logged).

The runtime state is the only form of the configuration: there is no
separate configuration struct to build a state from. A device or test
fixture that needs a preconfigured state (the conformance DUTs, for
example) builds a factory-fresh one and sets it up through the state's own
setters, as ETS would, when `stack.loaded_at_boot()` reports
`Loaded::Fresh`, and then flushes.

### Application readiness and configuration progress

Consume communication-object inputs through their generated typed fields:

```rust,ignore
let brightness = stack
    .consume_object(|objects| &mut objects.white)
    .map_or(0, u8::from);
```

The stack returns an owned DPT value and acknowledges the selected object's
update. It returns `None` while the application is unavailable, so the caller
chooses a safe fallback. Consumption retains the commanded value for bus reads;
it returns the current value even when no new telegram has arrived.

Use `stack.status().application.is_operational()` to gate other application
activity. The protocol's `stack.is_running()` still reports only the APP run state.
Readiness additionally requires the profile's necessary resources to be loaded,
so unloading an address or association table immediately makes the application
unavailable even if the APP run state has not changed.

`stack.watch_status()` returns an optional receiver for complete current
snapshots. Late subscribers receive the current value; slow subscribers receive
the latest snapshot without reconstructing a lifecycle event history. The
existing lifecycle events remain protocol run-state events. Direct users of
`stack.state()` must call `stack.publish_status()` after mutations to wake
observers; ordinary router and persistence operations publish automatically.

### Dirty Tracking

`HasPersistence::mark_dirty()` is called on accepted persistent changes,
including property, memory and memory-bit writes; volatile programming
mode, RAM writes and rejected writes leave the state clean. The flag only
says "flush now": the router flushes after the dispatch and clears it on
success. A failed flush leaves it set, so the next flush retries it, and
`stack.status().persistence` reports the failure count. Nothing retries on
a timer: a medium that keeps failing is treated as a broken device.

### Storage Backends

**Write-through config file** (for Linux userspace, in `examples/support`):
the device state's persistent sections in a binary `ByteNv` image, flushed
by the router before each response. See
`firmware/linux/eth_light_switch` for the complete wiring.
```rust
use support::storage::{FileIdentity, LinuxConfigNv, dump_config, open_config_nv};
use zweidraehte_device::storage::{ConfigStorage, Loaded};

pub type MyStorage = ConfigStorage<LinuxConfigNv>;

let identity = FileIdentity::load_or_provision("device_identity.json", SERIAL)?;
static STORAGE: StaticCell<MyStorage> = StaticCell::new();
let storage = &*STORAGE.init(ConfigStorage::new(open_config_nv("device_config.bin")?));

// The state starts factory-fresh: the StateInit carries no loaded config.
// `new` applies the stored sections (or formats a blank file) before it
// returns.
let state_init = SystemBStateInit::new(StaticIdentity::new(*identity.serial_number()));
let (stack, runner) = zweidraehte_device::new(resources, link, state_init, platform, memory_map, storage)
    .unwrap_or_else(|error| panic!("cannot use the config file: {error:?}"));
```

`dump_config(path, &factory_fresh_state, &mut stdout)` prints what a
config file holds, section by section, without writing to it.

A medium the stock stores do not cover plugs in below `NvConfig`: implement
`zweidraehte_nv::NvStore` for it (or `ByteIo` / `SectorIo` to reuse `ByteNv`
/ `FlashLog`).

The configuration may also span two stores. `open_split_config::<LogArea,
ImageArea, Routes>(flash_io, fram_io)` keeps every section in a flash log
except those a firmware `Routes` type lists, which go to a byte image on
another medium (the application parameters on an FRAM, say). Each store
boots, fingerprints and compacts its own share. Routes that separate a
table's control Record from its data do not compile.

**Embedded backends** (RP2040 / STM32 flash, FRAM) implement the
storage-layer seams (`SectorIo`, `ByteIo`, `SequenceNumberStorage`, …)
for their medium. The device declares every store once, with
`zweidraehte_device::storage_layout!`: a placement type per store, naming a
`Medium` of its board and an `Area` on it. Which medium holds which store
depends on the board (an STM32 board may keep its SIAT on an FRAM or in
flash), so the platform crates provide only the media and their geometry.
The macro checks at compile time that every area suits its medium and that
no two stores on one medium overlap, and emits a `STORAGE_LAYOUT` list. The
platform's `storage_platform!(STORAGE_LAYOUT)` takes that same list to
reserve the flash stores from the linker (with `-Tstorage.x` in the
device's `build.rs`, a firmware image that grows into them fails to link)
and, on STM32, to scope the flash ECC recovery. The core's `open_*`
functions take a placement as a type parameter and open the store over its
own region of the medium. The live stores
group in one `Storage` struct, named through its aliases (`ConfigStorage` /
`SecureStorage` / `SecureRoutingStorage`, whose third slot is the IP Secure
multicast-timer watermark in a store of its own) in
`StackDefinition::Storage` and
handed to `new()` as a `&'static`:

```rust
zweidraehte_device::storage_layout! {
    /// The config log, in flash bank 2 below the provisioning page.
    ConfigArea: InternalFlash = InternalFlash::in_bank2(InternalFlash::below_provisioning(16 * 1024));
    /// The SIAT and sequence counters on the board's FRAM.
    SiatArea: Fram = Area::new(0, 512);
}
// Linker reservation of the flash stores, and their flash ECC recovery.
stm32_common::storage_platform!(STORAGE_LAYOUT);

// main(): STORAGE.init(SecureStorage::new(
//     open_config_log::<ConfigArea>(StmFlashIo::new(flash)),
//     open_packed_seq::<SiatArea, SIAT_SIZE>(FramChip::new(fram)),
// ))
```

The firmware family commons provide the media (`stm32_common::InternalFlash`
and `Fram`, geometry from embassy-stm32's chip feature;
`rp_common::QspiFlash`, size from the board's `flash-*` feature), their
`Io` handles (`StmFlashIo`, `FramChip`, `RpFlashIo`), store-type aliases
(`ConfigLog`, `FramSeqStore`, `SiatLog`) and helpers for the
shipped layouts (`InternalFlash::below_provisioning`, `in_bank2`,
`rp_common::STORAGE_BASE`) — see `docs/STACK_ARCHITECTURE.md` §3.14.

## Defining a New Device

### Step 0: Pick a BCU family

**Use System B.** It carries all three media (TP1, KNX-RF, KNX/IP),
KNX Data Secure and KNX IP Secure, and the deepest conformance
coverage; everything below this line is written for it.

The full stack also implements **System 7 on TP1** (mask 0705h), with
Data Secure available through `system_7::SecureTp1`. Choose it only when
a device has to match an existing System 7 installed base or toolchain —
the mask a product declares is the manufacturer's choice, and nothing in
ETS rewards the older family. Building on it costs no extra effort: select
`system_7::Tp1<Definition, COT_ADDRESS>` instead of
`system_b::Tp1<Definition>` (or the matching `SecureTp1` preset); see
[`firmware/stm32/g0_tp1_system7_light_switch`](../firmware/stm32/g0_tp1_system7_light_switch/)
next to its System B sibling, both running the same
`devices::light_switch` definition. You give up RF and KNX/IP, not Data
Secure. The family differences are catalogued in
[`STACK_ARCHITECTURE.md` §3.11](STACK_ARCHITECTURE.md#311-bcus--system_b-and-system_7).

`zweidraehte-microdevice` is a separate choice for fixed-map BCU1/BCU2 or
very small System 7 TP1 targets. It does not consume `DeviceDefinition` or
the presets below: firmware owns a `Microdevice<F>` and polls it directly.
Use it for the hardware/runtime constraints it models, not merely as a
shorter full-stack API — and note that it is **experimental**: much less
tested than the full stack, with no production use behind it.

One difference reaches the device definition either way:
`#[ets(index = N)]` on a communication object is a **0-based logical
index**, and the object number ETS shows is `N + FIRST_ASAP` — 0 on
System 7, 1 on System B, whose CO table cannot express ASAP 0. Write
definitions from 0 and a shared one works on both families.

### Step 1: Device Descriptor

```rust
pub const DEVICE_DESCRIPTOR: DeviceDescriptor = DeviceDescriptor {
    mask_version: MaskVersion::SystemBTp1,
    manufacturer_id: 0x00FA,
    hardware_type: [0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
    application_id: 0x0100,
    application_version: 0x01,
    max_address_table_entries: 16,
    max_association_table_entries: 16,
    max_com_objects: 8,
    pei_type: 0,
};
```

### Step 2: Parameters and Communication Objects

The example device crate enables `#![feature(adt_const_params)]` at its root.
The product macros come from `zweidraehte_ets_model`.

```rust
use zweidraehte_ets_model::{ets_com_objects, ets_params};
use zweidraehte_proto::dpt::DPT_Switch;

#[ets_params]
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct MyParams {
    #[ets(display = "Brightness")]
    pub brightness: u8,
}

#[ets_com_objects]
pub struct MyComObjects {
    #[ets(index = 0, display = "Switch", function = "Switching", flags = C | W | T | U)]
    pub switch: DPT_Switch,
}
```

`#[ets_com_objects]` emits object metadata, a runtime container and a typed
`Index` enum. A product shared by both stacks can use
`#[ets_com_objects(runtime_cfg = "full")]` to compile the runtime container
only with `full`. The micro stack uses the metadata to build its raw table rows.

### Step 3: `DeviceDefinition` and Preset

Implement only the independent product/application/hardware choices, then
select the profile as a type alias:

```rust
#[derive(Debug, Clone, Copy)]
pub struct MyDefinition;

impl DeviceDefinition for MyDefinition {
    const DEVICE: &'static DeviceDescriptor = &DEVICE_DESCRIPTOR;
    const MAX_APDU_LENGTH: u16 = MAX_APDU_LENGTH_EXTENDED;

    type Params = MyParams;
    type ComObjects = MyComObjects;
    type LinkLayer = TpUartLinkLayerBuilder<MyUartTx, MyUartRx>;
    type Identity = FlashIdentityData;
    type Storage = MyStorage;
}

pub type MyDevice = zweidraehte_device::bcus::system_b::Tp1<MyDefinition>;
type MyState = <MyDevice as StackDefinition>::State;
```

The state projection is useful for declaring a storage region, but firmware
does not choose the state's internal generic parameters. The descriptor is
the source of truth for table capacities; presets validate their derived
const sizes during state construction.

Message storage is also configured here. `type Buffers = BufferManager<N>;`
selects the pool capacity (default: eight), and `const BUFFER_SIZE: usize`
selects the bytes per buffer. The default comes from `buffer_size_for_link`,
which includes the APDU limit, headroom and the chosen link layer's framing.
Override it only when more storage is needed; it does not change the advertised
APDU limit. Presets forward both settings, so startup only names
`StackResources<MyDevice>`.

For KNX/IP, the definition also implements `KnxNetIpDefinition`, and the
preset consumes the same feature set as the link-layer builder:

```rust
impl KnxNetIpDefinition for MyDefinition {
    type Transport = LinuxIpTransport;
    type Features = KnxIpDeviceUdp;
}

type MyDevice = zweidraehte_device::bcus::system_b::Ip<MyDefinition>;
```

The available System B preset types are:

| Device | Preset |
|---|---|
| TP1 | `Tp1<C>` |
| KNX-RF | `Rf<C>` |
| KNX/IP device | `Ip<C>` |
| KNX/IP-to-TP1 interface | `IpInterface<C>` |
| Data Secure TP1 | `SecureTp1<C, P2P = NoP2p>` |
| Data Secure RF | `SecureRf<C, P2P = NoP2p>` |
| Data Secure RF retransmitter | `SecureRfRetransmitter<C, P2P = NoP2p>` |
| KNX IP Secure + Data Secure | `SecureIp<C, P2P = NoP2p>` |

System 7 provides `Tp1<C, COT_ADDRESS>` and
`SecureTp1<C, COT_ADDRESS, P2P = NoP2p>`. The COT address is a product
layout fact absent from `DeviceDescriptor`, so it remains explicit.

### Step 4: Optional Device Hooks

Most devices use the default `NoDeviceHooks`. To add an application-specific
interface-object augment, implement `DeviceHooks` and select it in the
definition:

```rust
pub struct MyHooks;

impl DeviceHooks for MyHooks {
    type Augments<'a, D: StackDefinition> = EasterEggAugment;

    fn create_augments<'a, D: StackDefinition>(
        _state: &'a D::State,
        _platform: &'a D::Platform,
        _layer_ctx: &'a LayerContext<D>,
    ) -> Self::Augments<'a, D> {
        EasterEggAugment
    }
}

impl DeviceDefinition for MyDefinition {
    // ...the Step 3 inputs...
    type Hooks = MyHooks;
}
```

The preset always installs its required medium/security augments first and
appends this bundle using `AugmentChain`. `DeviceHooks` therefore describes
only what is unique to the application. For several hooks, return a
`#[derive(ServiceRegistry)]` bundle; do not copy the preset's augment list.

Hooks cannot add fields to persistent device state. A custom memory map,
state shape, interface-object container, persisted extension, AL service
set, or layer composition is the boundary for a custom preset or direct
`StackDefinition`. That low-level API remains supported for advanced users
and is used by conformance fixtures whose memory maps intentionally differ
from production devices.

### Step 5: Startup

Open the configuration store and read the factory identity before starting the
stack. A System B TP1 device passes those inputs to the runner like this:

```rust
let state_init = SystemBStateInit::new(identity);
let link = TpUartLinkLayerBuilder::new(uart_tx, uart_rx);

static RESOURCES: StaticCell<StackResources<MyDevice>> = StaticCell::new();
let (stack, runner) = zweidraehte_device::new(
    RESOURCES.init(StackResources::new()),
    link,
    state_init,
    (),
    MyDevice::memory_map(),
    storage,
)
.expect("the config store is usable");
```

The constructor creates the device state and restores saved configuration.
Spawn the runner, then use the stack handle from application tasks. The
[STM32 TP1 light switch](../firmware/stm32/g0_tp1_light_switch/src/main.rs)
shows the complete setup, including the UART, flash store and executor.
The [Linux IP light switch](../firmware/linux/eth_light_switch/src/main.rs)
shows the corresponding IP platform and link builder.

## Architecture Diagram

```mermaid
flowchart TB
  DD["DeviceDefinition<br/>descriptor · params · COs · link · storage"]
  Hooks["DeviceHooks<br/>application-only augments"]
  Preset["Standard preset<br/>Tp1 · Rf · Ip · Secure…"]
  SD["StackDefinition<br/>resolved compile-time bill of materials"]
  State["SystemB/System7 DeviceState<br/>tables · application · extension state"]
  ProfileAug["Mandatory profile augments<br/>medium · security · diagnostics"]
  Chain["AugmentChain"]
  IO["InterfaceObjects<br/>base roster + contributed objects/PIDs"]
  Storage["Storage backend<br/>flash · FRAM · JSON"]
  Layers["NL / TL / AL / link layer"]

  DD --> Preset --> SD
  Hooks --> DD
  SD --> State
  Preset --> ProfileAug --> Chain
  Hooks --> Chain
  Chain --> IO
  State --> IO
  State <--> Storage
  SD --> Layers
  IO --> Layers
```

## Writing a Custom Extension with Persistent State

To create an extension that owns persistent state and provides augmentation:

### 1. Define the runtime state and its sections

The runtime state holds the persisted fields in `Cell`s, so the augment can
change them through `&self`. Its persisted form is a Record, encoded field
by field with the `RecordWriter`/`RecordReader` cursors; one factory value
serves `new`, `on_erase` and the section reset:

```rust
pub struct MyExtension {
    counter: Cell<u32>,
}

impl MyExtension {
    const FACTORY_COUNTER: u32 = 0;
}

impl ExtensionState for MyExtension {
    type Resources = ();

    fn new(_resources: ()) -> Self {
        Self { counter: Cell::new(Self::FACTORY_COUNTER) }
    }

    fn on_erase(&self, code: EraseCode) {
        if matches!(code, EraseCode::FactoryReset | EraseCode::FactoryResetKeepIA) {
            self.counter.set(Self::FACTORY_COUNTER);
        }
    }
}

/// The device's own section: an id from the application range.
const COUNTER_SECTION: SectionId = ids::APPLICATION_FIRST;

/// One Record: `[counter, BE × 4]`.
impl ExtensionSections for MyExtension {
    fn owns(id: SectionId) -> bool {
        id == COUNTER_SECTION
    }

    fn for_each_section(&self, f: &mut impl FnMut(Section)) {
        f(ConfigRecord::section::<u32>(COUNTER_SECTION));
    }

    fn read_section(&self, _id: SectionId, offset: u16, buf: &mut [u8]) {
        ConfigRecord::read::<u32, 4>(&self.counter.get(), offset, buf);
    }

    fn apply_section(&self, id: SectionId, offset: u16, bytes: &[u8]) -> Result<(), SectionError> {
        if id != COUNTER_SECTION {
            return Err(SectionError::UnknownSection);
        }
        self.counter.set(ConfigRecord::decode::<u32, 4>(offset, bytes)?);
        Ok(())
    }

    fn reset_section(&self, _id: SectionId) {
        self.counter.set(Self::FACTORY_COUNTER);
    }
}
```

A record with several fields gets a small private struct with a `FACTORY`
constant and a `SectionBytes` impl written with the cursors; see
`IpExtensionState`'s `IpRecord`. Add a per-field test with
`sections::test_support::assert_field_persists` next to the extension.

### 2. Define the augment

The augment is a *separate* struct that borrows the state. For a fixed list
of PIDs, `#[interface_object_augment]` generates the `Augment<D>` impl from
the `#[io(…)]` field DSL — the read/write closures reach the state through
`this.state`:

```rust
#[interface_object_augment(target_objects = [InterfaceObjectType::Device])]
pub struct MyAugment<'a> {
    pub state: &'a MyExtension,

    #[io(pid = MY_PID, pdt = PDT_UnsignedLong, access = RW,
         policy = AccessPolicy::READ_OPEN_WRITE_TOOL, rl = 3, wl = 3, intercepts,
         read  = |this: &Self| this.state.counter.get().to_be_bytes(),
         write = |this: &Self, data: &[u8]| -> Result<WriteResponse, PropertyError> {
             this.state.counter.set(u32::from_be_bytes(data[..4].try_into().unwrap()));
             Ok(WriteResponse::Echo)
         })]
    _counter_io: (),
}
```

Use `target_objects` + `intercepts` to add PIDs to an existing object (as
above, on the Device Object), or `additional_objects = [X]` to provide a new
object — the latter needs a PID 1 `OBJECT_TYPE` entry. (Augments needing
hand-written dispatch can `impl Augment<D>` directly instead.)

### 3. Implement Extension

Since this extension needs no platform, use `Extension<()>`; `create_augment`
returns the augment borrowing the state:

```rust
impl Extension<()> for MyExtension {
    type Augment<'a, D: StackDefinition> = MyAugment<'a> where Self: 'a;

    fn create_augment<'a, D: StackDefinition>(
        &'a self, _platform: &'a (),
    ) -> Self::Augment<'a, D> where (): 'a {
        MyAugment { state: self }
    }
}
```

### 4. Wire it into the device

```rust
type MyState = SystemBDeviceState<ADT, AST, COT, MyDevice, MyExtension>;

zweidraehte_device::system_b_standard_stack! {
    stack: MyDevice, device: &DEVICE_DESCRIPTOR,
    params: Params, com_objects: MyComObjects,
    link_layer_builder: …, platform: (),
    extension_state: MyExtension, state: MyState,
    al_extensions: (SystemBAlServices, DomainAddressService),
    layer_builder: PlainDeviceBuilder,
}
```

The counter is persisted and restored across power cycles through its
section: a write marks the device dirty, and the flush finds the changed
Record.

To compose this extension's augment with one or more extra augments
(e.g. `EasterEggAugment`), wrap them in a `#[derive(ServiceRegistry)]`
struct and hand it to the macro's `augments: { bundle, create }` slot,
as shown in the "Augments" section earlier.
