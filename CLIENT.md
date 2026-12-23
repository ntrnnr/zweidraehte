# zweidraehte-client

The host-side KNX client provides bus access, explicit management services and
ETS-style configuration downloads. It supports KNX/IP tunneling (plain over
UDP, KNX IP Secure over TCP), KNXnet/IP routing (plain and KNX IP Secure), a
KNXnet/IP device management connection to a KNX/IP device itself (plain or
secure) and cEMI USB interfaces, with Data Secure above the connector. The device and client stacks share the pure
transport state machine and packet codecs in `zweidraehte-proto`.

`IndividualAddress` and `GroupAddress` implement allocation-free `FromStr` with
typed bounds errors. Individual addresses use `area.line.device`; group addresses
accept three levels, two levels, or a decimal raw value. The library usage example
is a compiling `no_run` doctest.

ETS runtime bindings use the same protocol `GroupAddress`.
The TUI keeps a three-level-only input adapter, including its existing acceptance
of zero; project validation determines which bindings can be commissioned.
Numeric group-address constructors reject out-of-range components with a panic,
including in release builds, instead of masking them. Text input uses the fallible
protocol parser. All valid 16-bit addresses retain their wire representation.

Runtime binding iteration retains insertion order and the first/sending binding.
Wire-table generation belongs to the download builder, whose profile-specific
ordering must not be replaced by a universal sort.

## Crate boundaries

| Owner | Responsibility |
| --- | --- |
| `zweidraehte-proto` | Allocation-free addresses, packet codecs, table formats and the pure transport state machine, shared with embedded stacks |
| `zweidraehte-ets-files` | XML/packages, checked product selection, editable product evaluation, translations, parameter descriptions and keyring file formats |
| `zweidraehte-project` | Authored project data, keys, mutable programming state, journals and writer exclusion |
| `zweidraehte-download` | Provider normalization, profiles, offline builds, refusals, the procedure interpreter and the load and unload tasks over abstract device management |
| Client `bus` (`download` feature) | `BusDeviceManagement` and `BusNetworkConfiguration`: the load task's services over a `KnxBus` |
| `zweidraehte-commissioning` | Product acquisition, key resolution, planning, status, batch execution and persisted programming records, over the client's bus |
| `zweidraehte-editor` | Editing a project with open devices, undo, status calculation and the queue of operations, for any front end |
| CLI / TUI | Commands, interaction and presentation over the shared project operations |

The boundaries follow ownership and lifetime. Editable product data belongs to
ETS-files; bus conversations belong to the client; durable outcomes belong to
the project. Concrete owners and borrowed views keep these responsibilities
reusable without an inheritance hierarchy or a second frontend implementation.

## Bus ownership

`KnxBus` owns the driver task and connector. Group traffic uses the bus directly.
`DeviceConnection` owns one connected management conversation and its private,
driver-issued connection ID. Stale handles cannot send, change keys, consume
secure sequence numbers or close a replacement conversation—even at the same
address. Closing a handle after its conversation ends is locally successful.
`NetworkManagement` provides addressing, discovery and connectionless services.

`bus/` contains the handles, management services, framing and private driver.
The driver uses the shared protocol `BasicConnection` directly and applies each
transport transition before processing follow-up actions. A connected request
has one completion mode: acknowledgement or response (optionally service-specific).
A secure connection is exposed only after synchronization completes. Retries reuse
the pending encoded frame; a new synchronization attempt gets a new challenge.
Tunnel-specific state lives beside the IP connector.

The routing connector has no interface to ask: the client sends from an
individual address of its own, on a routing multicast address and host
interface the caller names (`RoutingTarget`). Routing is unconfirmed, so the
connector confirms each frame locally once it is on the network, after the
ROUTING_BUSY flow control of 03/08/05 §2.3.5. System broadcasts go out as
ROUTING_SYSTEM_BROADCAST on 224.0.23.12. On a secured routing group the
connector wraps every frame with the group's backbone key and a group-wide
48-bit timer, which it learns from the group before it sends or delivers
anything (03/08/09 §2.2.2). The client keeps no timer across runs.

The KNX IP Secure tunnelling connector runs the same tunnel state machine in
its TCP mode (route-back endpoints, no TUNNELLING_ACK, sequence counters not
evaluated) inside a sans-io secure session: the Curve25519 handshake, the
optional check of the server's Device Authentication Code, the user's
authentication, SECURE_WRAPPER with 48-bit sequence numbers, and keepalives
(03/08/09 §2.2.3, §2.4.1). `SecureTunnelTarget::from_keyring` takes the user,
password and authentication code of a tunnelling slot from an ETS keyring.

The device management connector reaches a KNX/IP device itself rather than
the bus behind it (03/08/03), over the same tunnel state machine with the
device management connection type, plain or inside a secure session as the
management user (`SecureTunnelTarget::device_management_from_keyring`). The
connection carries the device's cEMI local management and, from device
management version 2 on, its cEMI transport layer (§2.6). The connector
translates between that transport layer and the link-layer frames the bus
task speaks, so the bus task, device management and every load run
unchanged over it: the bus is the one device. The connection reopens on the
next use after it dropped, for up to 60 s; a tunnel does not reconnect.

A USB interface is a device of its own. `KnxBus::read_local_property` and
`write_local_property` reach its properties through cEMI local management
(`M_PropRead`/`M_PropWrite`, answered in link-layer mode as well), and
`set_interface_address`, `set_interface_rf_domain` and
`set_local_programming_mode` build on them. Writing the interface's address
changes the address the bus sends from at once. Tunnelling and routing
offer no local management and return `BusError::Unsupported`; over a device
management connection the device's local management is the connection's.

During a load, the project session moves a KNX/IP device to a direct device
management connection once its address and IP configuration are loaded,
where a search finds it by serial number and it offers device management
version 2 (`BusDeviceManagement::switching_to_direct`). A device managed
under Data Secure stays on the bus it started on, as its sequence counters
belong to that bus's security store.

`connector::BusTarget` (also exported at the crate root) holds an endpoint before
it is opened. It is available without `cli`: use `BusTarget::Ip(address)`,
`BusTarget::IpRouting(target)`, `BusTarget::IpSecureTunnel(target)` or
`BusTarget::IpDeviceManagement(target)` in a bus-only build, or
`BusTarget::Usb(selector)` with `usb`. Open it with
`KnxBus::builder().with_security(store).connect(&target)`, or with
`KnxBus::connect(&target)` for an empty store. Nothing on this path reads CLI
arguments, environment variables or credential files. `KnxBus::connect_ip` is
the one-line shortcut, and custom connectors use the builder's `attach`.

Device and network management take typed addresses instead of one method per
variant. `DeviceConnection::memory_read` and `memory_write` take a
`MemorySpace` (`Standard`, `Extended`, `User`, `FilterTable`, `Router`), and
writes take a `WriteCheck` (`Acknowledged`, `DeviceVerify` for Verify Mode
echoes, `ReadBack`). Property services take a `PropertyAddress`; its
`Indexed` or `Extended` addressing selects the standard or AN163 service.
`NetworkManagement` selects devices with an `AddressTarget`
(`ProgrammingMode` or `Serial`). Domain-address services also take a
`BroadcastForm` where their protocol distinguishes ordinary and system broadcasts.
Serial-addressed writes that change device state take a `Protection` (`Plain` or `Secure`).
Combinations no service provides return `BusError::Unsupported`.

`cli::TargetArgs` and `OptionalTargetArgs` only translate arguments into this
value. Import `zweidraehte_client::BusTarget` instead of the former
`zweidraehte_client::cli::BusTarget`. USB's optional variant and match arm live
together in `connector/target.rs`, so a build cannot select an unavailable
connector and no disabled-feature runtime fallback is needed.

## Configuration and download

`Device::from_product` binds an editor to a checked `SelectedProduct`.
Untranslated instances share a lazily built program and lookup tables through
that selection. Parameter values, bindings, visibility and module expansion
remain local; translated editors start from the original document. Resolved
geometry remains an owned per-evaluation value. The selection retains its cached
definition until the selection and its editors are dropped; see
[product selection](docs/ETS_FILES.md#product-selection) for this tradeoff.
`Device::evaluate` checks edits, derivation, effective settings and geometry;
its borrowed `EvaluatedProduct` prevents mutation while the result is in use.
Its resolved product retains the sorted active module instances and final
allocator arguments used for geometry (`ProductData::modules()`);
`into_product()` transfers it.

`zweidraehte_commissioning::MaterializedDevice::from_evaluated` encodes that result with
`zweidraehte_download::provider::encode` and combines it with an
`InstallationConfiguration` (address, links, topology, optional APDU ceiling).
It returns a `MaterializedDevice<Unkeyed>` holding the authored
`SecurityIntent`. Key resolution reads the intent; `into_keyed(keys)` replaces
it with `ResolvedKeyMaterial`, and only a `MaterializedDevice<Keyed>` yields the
download builder's input through `provider_device()`. The value types
(`InstallationConfiguration`, `EncodedConfiguration`, `ResolvedKeyMaterial`,
security and topology values) belong to `zweidraehte_download::provider`.

`EvaluatedProduct::parameter_overlays()` owns programming selection, effective
values and storage/type resolution. It yields memory defaults first, visible
references and legacy/property values next, then derived replacements. Sorting
or collapsing overlays would change union writes. The encoder applies reference overlays in their defined write order. When
references share storage, the final write supplies the stored value.
`procedure_selector(id)` supplies the exact requested root/module
value and its dynamic activity, including hidden active controls.

Programming status includes the [product programming identity](docs/PRODUCT_FINGERPRINT.md).
Master Data keeps its separate exact-document identity.

Everything a download writes and runs comes from the download crate:

1. `provider::Device::new` normalizes the configured device and settles its
   `Programmability`: products the builder refuses (no management model,
   manufacturer or system plug-ins, external software, and product defects).
2. `build::device_profile` resolves the mask's profile from Master Data.
3. `build` makes the image and procedure for a set of `DownloadOptions`; it
   refuses an unprogrammable product with `BuildError::Unprogrammable`.
4. A task runs against a device through a `DeviceLink`, the way to that one
   device: `DeviceLink::new(&mut device, request).perform(task, state)`.
   The tasks are `Load`, `Unload`, `Compare`, `Info`, `Read` and `Reset`.
   A load is the whole of it: address assignment, Data Secure
   reconciliation, mask identification, authorization, pre-download
   checks, the build and the procedure.

A `TaskRequest` names the configured device, its Master Data, the couplers
on the way, the tool's interface and the project's access key. What only
one task needs is that task's own: a `Load` takes its `DownloadOptions`,
the network services and the callbacks. Every task leaves a
`TaskOutcome<T>`: the state the device is in as far as the task
established it, warnings, what the couplers on the way reported, and the
result. `LoadOutcome` is the outcome of a task that finds nothing.

The client supplies the device services. `BusDeviceManagement` is the
`ToolAccess` to one device behind a `KnxBus`: it implements
`DeviceManagement` for the device and its connection, `InterfaceControl`
for the bus's interface and `CouplerAccess` for the couplers on the way.
`BusNetworkConfiguration` implements `NetworkConfiguration` for address and
serial-number services. Both need the `download` feature. The task reports its
stages through `LoadCallbacks` and asks the caller for decisions it cannot make
(a full download in place of a partial one, a replacement device, a
conflicting address). A `LoadOutcome` carries the resulting
`DeviceProgrammingState`, warnings and the result, so a failed load still
reports what it established.

Master Data is used directly as `zweidraehte_ets_files::MasterData`, which
carries its SHA-256 fingerprint from parsing. Acquisition goes through the
ETS-files `MasterDataLoadRequest` and returns its `MasterDataError` unchanged.
Project adapters preserve it as `Error::MasterDataLoad`; library callers match
the variants and inspect `Error::source()` without parsing a message.

Association byte coding lives in proto's `AssociationTableFormat` trait and
`AssociationTableView<F>`. Both device stacks decode through the same bounded
view; the codecs borrow caller-owned storage and need neither `std` nor
allocation.

## Errors and API stability

Connectors and bus services return `BusResult<T>` / `BusError`; those errors
contain no project outcomes. `zweidraehte_commissioning::Error` converts
upward at project boundaries and wraps a failed task as
`Error::Load(LoadError)`. `Error::ProjectBatch` owns a boxed
`ProjectBatchFailure`, including the reports of devices programmed before the
failure. The commissioning `Error` names
devices and nets with their typed identifiers. Its other variants classify the
failure by domain and carry an `ErrorDetail` for display that only the library
constructs. Frontends report their own failures with their own error types.

Public errors, options, reports and growing vocabularies are
`#[non_exhaustive]`. Build an options value from `Default` or its constructor,
then assign fields; match such enums with a wildcard arm. Types whose
documentation says "Exhaustive by design" stay matchable.

Raw management accepts a borrowed `ManagementKeys` view, assembled from serial,
Tool Key and FDSK references. `zweidraehte-commissioning` owns key lookup,
generation and provenance. Secret accessors borrow redacted, zeroizing storage.
`zweidraehte_commissioning::KeyResolver` is the resolver: the project's key
store, with an ETS keyring beside it where one is handed in.

## Project programming

`ProjectCommissioningSession::plan_keyring_import` resolves source entries into
a validated `KeyringImportPlan`, retaining writer exclusion through review and
application. Its consuming `apply` rechecks inputs, commits keys, records sequence
observations and compacts. CLI and TUI share matching and conflict checks;
structured failures preserve partial persistence outcomes. Runtime keyring
matching uses a separate policy for connecting to a device. ETS-files owns
password protection and file parsing.

`ProjectOperationInputs::load` owns a saved project snapshot, products, catalogs,
and decrypted keyring for one `ProjectInputRequest`. CLI load/unload/dry-run and
TUI load/unload use this path. Loading and `into_programming()` leave project files
untouched. The resulting `ProjectProgramming` owns both the inputs and the plan, so
a plan cannot execute against products or keys loaded for another request; the
inputs also lend their planner for inspection.
Status and operation acquisition share product caching and catalog selection.
Every product compiles against one installation catalog: an explicit
installation file, read and watched when an unbound product needs it, or the
newest cached/downloaded generation, advanced by newer package documents of
the same schema. Automatic Master Data acquisition
retains the existing external cache/download policy.

`ProjectSetupRequirement` identifies initialization, recovery, missing credentials,
tool-key generation and physical target selection without exposing secrets.
Missing credentials stop planning with `Error::ProjectSetup`; `requirements()`
inspects the remaining setup needs of a successfully configured plan, including
explicit target overrides. Frontends own prompts, initialization policy and
authorization to generate keys. `initialize()` rechecks captured inputs under
writer exclusion, then refreshes project revisions. `begin_session()` rechecks
them under exclusion again and retains the writer for execution. Changes to
authored source, credentials, state or explicit external inputs require reloading
with `Error::OperationInputsChanged`; setup cannot silently adopt new inputs.

`ProjectPlanner` borrows one short-lived project snapshot, its products, Master Data,
state and key sources. One evaluation path resolves each requested device and
required secure peer, credentials, SIAT, catalog, manifest and missing observations.
Status views and batch planning consume those entries; preview uses the same
materialized input. Required peers do not become physical programming targets.
Planning binds each product's catalog once and retains it through preparation.
Master Data acquisition is explicit: use the owned input bundle or call
`ProjectMasterData::load_for` and `ProjectPlanner::with_master_data` before
planning. Without it, only product-bound documents are available; missing
inputs return `Error::MissingCatalog`.
In `crates/zweidraehte-commissioning/src/`, `product.rs` owns product loading
and evaluation; `lib.rs` owns planning; `session.rs` owns batch execution;
`operation.rs` owns bus lifetime and finalization; `persistence.rs` owns outcome
journaling and persisted image conversion.

`ProjectProduct` shares one immutable `SelectedProduct` per exact package digest
and catalogue item. Its borrowed `program()`, `product()` and `document()` views
belong to that same selection; mutable runtime values remain per device.
Generated or loose XML uses `product::SelectedProduct::from_document`, which is
available without archive support and checks the application count and supplied
hardware relation. Editors retain that selection alongside their baggage.

Persistence records each device's `DeviceProgrammingRecord`: the parts the
load task reports loaded, the device's address, serial, association row width
and loaded key, the SHA-256 digest of each part's offline build, and
commitments to the credentials it carried. A part is current while its digest
matches the project's current build. Project and ETS imports share checked
`SecretBytes` merging, preserving all corroborating provenance.

`ProgrammingBatchPlan` owns planned devices and their download options. A
`ProjectTask` says what the batch does: `Update` loads what each device's
status says is stale, `Load(options)` and `Unload(options)` name the parts. An
explicit `Load` leaves out a current address unless the address is all it
loads. `use_programming_button` finds a device by its button even where its
serial number is known; `set_current_address` says a device answers at
another address now, so it is readdressed by the serial it reports there.

Serial acquisition uses the exact product mask's catalog management model,
including descriptor-qualified identifiers. `SerialAddressingSupport` preserves
unknown evidence explicitly. BCU1 and non-managed products do not support the
shortcut; missing entries and unknown models fall back to programming-button
discovery for address assignment, or the existing address for other operations.
Only supported products with a nonzero resolved serial use serial targeting.
The TUI uses this same result, including serials resolved from keys or keyrings.
This static choice precedes discovery; programming still validates the live profile.

`ProjectStatusCache::load` acquires saved project state, explicit keyring/catalogue
inputs, and immutable products as `ProjectStatusInputs` through one library path
shared by CLI status/check and TUI refreshes. A draft is paired with its exact saved base. Content checks
bracket loading and evaluation; changed inputs return `StatusInputsChanged`.
`ProjectStatusCache` shares products by package store, digest and catalogue leaf,
and caches explicit Master Data by content through the same resource acquisition
code as project operations. Packages offer their own Master Data to the
project's installation catalog.

`ProgrammingSnapshot` keeps its view, computed scope and input revision together.
The ephemeral revision covers authored model/source, products, selected catalogues,
key metadata/credentials and complete durable evidence; it is not deployment
evidence or a persisted fingerprint format. Partial views can merge only under
the same revision; another revision replaces the whole view. Missing rows are
unknown. Borrowed `ProjectPlanner` inputs can produce snapshots without file I/O.

`zweidraehte-editor` is what a front end edits a project with. It knows no
terminal and no window: a front end draws what it lends and calls its commands.

`ProjectEditor` owns the project being edited. Its draft is always the source
text of the whole project, unsaved edits included. An edit of an open device is
rendered into the draft at once, and an edit of the project is carried to every
open device it concerns, or refused as a whole. The preview, the programming
status and a save therefore read the same text, and undo returns to an older
one. Serial numbers that an operation has stored since are kept through an undo.
Several devices can be open; each is a `ProductEditor`, which owns the runtime
product, its language resources, derived rows and lazy preview caches, and lends
them as an immutable `ProductView`.

The programming status is calculated on a worker thread. The channel it answers
on belongs to one request: an edit or a newer request drops the receiver, so
an outdated answer has nowhere to arrive. Before a result is taken over, the
captured files are checked again, without reparsing products. There is
deliberately no reuse of unrelated rows across different revisions.

`Session` joins the project with the bus. It holds the interface selection and
credentials, and a queue of operations that run one after the other, each on a
worker thread that opens the saved project itself. The draft is saved right
before an operation starts, so a queued one works with the draft of that moment;
if the save fails, so does the operation. No status is calculated beside an
operation, because it writes the records the status is compared with. When it
ends, on failure as on success, the session merges the serial numbers it stored
and calculates the whole status again. An operation asks the operator by a typed
`Prompt` and takes typed answers; the library operation owns the bus execution.

In the TUI, `Workspace` is either a product file on its own or the session of an
open project, showing one device. `FormView` holds the parameter pages laid out
for the terminal, `NavigationState` cursors, focus and presentation preferences,
and `OperationUi` the dialogs and the popup of the running operation, which
allows one at a time. `App` coordinates their commands. There is no `Deref`
chain or mutable product view.

```mermaid
flowchart TD
    App --> Workspace
    App --> FormView
    App --> NavigationState
    App --> OperationUi
    subgraph editor[zweidraehte-editor]
        Session --> ProjectEditor
        Session --> Operation[Queue of operations]
        ProjectEditor --> ProductEditor
        ProjectEditor --> Status[Status calculation]
        Operation --> Worker[Operation worker]
    end
    Workspace --> Session
    Workspace -. product file .-> ProductEditor
    Worker --> Execute[Commissioning operation]
    Status --> Evaluate[Commissioning status]
    UI[Renderer] -. borrowed views .-> App
```

`ProjectProgramming::execute(connect, &mut observer)` is the only public way to
program a project batch; selected and affected CLI/TUI operations both use it.
It opens the project session and the bus itself, keeps the initial target order
and explicit overrides, then replans each device from the journal, runs the
load or unload task and records the outcome one target at a time. Later targets
see earlier durable outcomes. A later failure retains prior reports, including
a successful operation whose journal write failed. This queue is not atomic.
The `ProgrammingObserver` hears each device's start and `LoadStage`, makes the
task's decisions and is polled for cancellation between devices.
`ProgrammingPolicy::generate_missing_tool_keys` authorizes materializing
missing Tool Keys under the project writer before bus access.

`ProjectOperation` owns the session and bus. Its explicit async finalizer
reconciles learned serials, disconnects, and compacts, attempting every remaining
phase after an error. `ProjectBatchFailure` retains earlier reports and the
failing target's report, plus typed state/finalization errors. Each
`ProjectDeviceReport` names its task, options, resulting state and warnings;
the batch report also carries successfully persisted serial updates.
An editor `Operation` keeps this typed result alongside its display summary. Serial updates
use the same project writer and compare the exact opened source before writing.

`ProjectManagementTarget::resolve` merges only identity, Tool Key and FDSK using
the same credential rules as programming. Invalid edited parameters, object
links, missing group keys and incomplete desired IP configuration cannot prevent
management access. Static products and supplied catalogs determine serial
addressing support; absent catalog evidence uses the known address and needs no
catalog download. Ambiguous serial answers remain errors.

`ProjectOperation::synchronize` owns active-device synchronization and explicit
recovery. `ProjectSynchronization::Recover` requires a session opened with
`begin_recovery`. It reads PID 59 and SIAT, journals observations and advances the
client floor monotonically. An explicit floor permits unavailable receivers;
malformed observations, ambiguous identity and persistence errors still fail
recovery. Credential fallback preserves I/O failures so a failed sequence journal
cannot be mistaken for an unavailable receiver. Ordinary synchronization reports
unavailable devices without claiming they were observed.

`read_device_memory` reads absolute product segments without compiling desired
bytes. `DeviceConnection::read_memory_range` checks the complete range and splits
requests using the smaller interface/target APDU, the service header, and actual
secure-management overhead. `BusDeviceManagement` shares this budget
calculation. Single-request memory methods remain available.

Management returns separate typed reports. `ProjectManagementFailure<T>` retains
partial observations or completed memory segments, the primary error and all
finalization errors. Programming and management share bus disconnect, recovery
completion and compaction; programming additionally reconciles its own learned
identities. The CLI handles arguments, output and blob files, exporting completed
segments even when a later read fails.

```mermaid
flowchart LR
    Identity[Authored identity and management keys] --> Target[Management target]
    Product[Static product and optional catalog] --> Target
    Target --> Sync[Synchronization and recovery]
    Target --> Read[Bounded memory inspection]
    Sync --> Journal[Durable observations and sequence floors]
    Read --> Report[Memory report]
    Journal --> Finish[Shared operation finalizer]
    Report --> Finish
```

`ProjectOperation::connect` opens the bus for the management operations, which
finalize themselves; their callers can borrow `bus()` and `session()` while the
operation is open. Cancellation is cooperative: await completion to receive all
outcomes. Dropping a future cannot perform async finalization.

`zweidraehte_project::ProjectStore` is a read-only snapshot. Consume it with
`into_writer()` to acquire a `ProjectWriter`, which owns exclusion and reloads
durable inputs while rejecting changed authored intent. The writer owns all
credential, journal, recovery, and authored mutations. Its `keys_mut()` returns
a borrowed `ProjectKeys` capability that cannot outlive exclusion.
`ProjectStore::initialize()` is a short-lived writer operation returning a new
snapshot; `ProjectWriter::initialize()` retains ownership for a larger edit.
Opening a snapshot leaves key-file permissions unchanged; the writer repairs
them to owner-only access on Unix.

The TUI's key edits and generated group keys, and the CLI's add-device FDSK
writes, use this same owner. Editors check their saved source before initializing
or editing keys. `update_authored_with_keys()` validates both source versions,
publishes credentials first, then updates source under the retained lock.
`ProjectStoreError::EditAfterKeyCommit` reports a later failure with credentials
already published, including partial initialization. Reopen and reconcile before
retrying: exclusion does not make the key, source, and state files one atomic
transaction, and a key-file I/O error can itself follow a rename.

`ProjectCommissioningSession` shares the `ProjectWriter` with every sequence
adapter and keyring import plan. `sequence_store()` and `prepare_security(keyring)`
retain exclusion even after session drop or `finish()`; the final writable handle
releases it. Explicitly disconnect the bus before finishing a session. Use
`inspect` for read-only planning; its callback cannot export a mutex guard.
Recovery uses narrow observation and sequence-floor methods.
Security composition is available without the `cli` feature.

The session executes batches and persists results. Recreate a planner after
changing project state; queued programming does this between devices so later
decisions include earlier outcomes. The project container format is unchanged.
Journals and snapshots written by the legacy commissioner still load: their
deployment evidence is ignored, and secure sequence counters survive.

## Application APIs

The client's crate root provides bus access, credentials and common protocol
values. Higher-level APIs have one owning crate:

| Crate | Public responsibility |
| --- | --- |
| `zweidraehte_commissioning` | Product acquisition, `MaterializedDevice`, planning, status, execution, persistence and their `Error`/`Result`. |
| `zweidraehte_download` | Provider values, builds, refusals, the interpreter and the load and unload tasks. |

Import project APIs from their crate, for example
`zweidraehte_commissioning::{ProjectPlanner, ProjectProduct}`. Bus response
parsing remains internal to the client.

Normal callers obtain `MaterializedDevice` through
`MaterializedDevice::from_evaluated(...).into_keyed(keys)`. The expert
`MaterializedDevice::from_parts(product, installation, encoded)` constructor
remains available for adapters supplying already evaluated or synthetic facts;
`product` must already carry its module geometry. It groups those facts without
proving they describe one consistent evaluation.

## Cargo features and dependency limits

The client has no default features. Its base API provides KNX/IP and custom
connectors, group traffic, management and Data Secure without ETS, project,
JavaScript, USB or clap dependencies.

| Feature | Adds |
| --- | --- |
| `usb` | USB HID connector and `BusTarget::Usb`. |
| `download` | `BusDeviceManagement` and `BusNetworkConfiguration` for the download crate's load task. |
| `keyring` | ETS `.knxkeys` import, including `SecurityStore::import_keyring`; no project dependency. |
| `javascript` | Product script execution via Boa. Scripts run only when an edit triggers them, so downloading defaults or a stored project never needs it; without it, a scripted edit returns an explicit error. |
| `cli` | Shared clap arguments, including the existing USB and keyring options; includes `usb` and `keyring`. |
| `master-data-download` | Fetching/caching Master Data. Without it, supply Master Data explicitly. |

Feature gates select modules and their re-exports. USB bus constructors live
with the connector; ETS keyring import lives in a separate security adapter.
Project-only mutation helpers stay in child modules beside the private values
they update. The `Usb` variant of `BusTarget` is available with the `usb` feature.

Project planning, status, execution and persistence are not a client feature:
they live in `zweidraehte-commissioning`, which depends on the client with
`download` and `keyring` and adds project storage and ETS archives.

Bus operations use `BusError`/`BusResult`. Product lowering returns
`zweidraehte_commissioning::ConfigurationError`/`ConfigurationResult`; project
operations convert these into the commissioning `Error`/`Result`. CLI keyring
loading uses `cli::SecurityArgsError` so its password errors do not depend on
project storage; the commissioning crate's `cli` feature converts them.

The CLI and TUI select the client's `cli`, `javascript` and
`master-data-download` features and depend on `zweidraehte-commissioning` with
`cli`; configuration conformance selects the latter two client features and the
commissioning crate.
Examples require `--features cli`. The download crate accepts prepared provider inputs directly. Enable
JavaScript in ETS-files when product edits require script evaluation.
Package signing and RSA remain outside the client's dependency requirements.

`zweidraehte-util::secret` owns `SecretBytes`, shared by secure bus access,
configuration, ETS keyrings and project storage. Its opt-in `secrets` feature
uses `no_std` plus `alloc`; default utility builds require neither allocation
nor hashing/zeroization dependencies. It has no parser, filesystem, executor,
UI or network dependencies. The existing project path re-exports the
same type; there is no second representation or conversion. Redacted debug
output, zeroization and SHA-256 fingerprints are unchanged. `key16` and
`key16_ref` return `SecretLengthError`; project storage and its client adapters
map that value error to the existing `KeyStoreError::InvalidLength`.

This removes the ETS keyring's dependency on project parsing and storage.
The installation and programming values belong to `zweidraehte-project`,
where they are available with `default-features = false`:

| Values | Consumers and contract |
| --- | --- |
| Key IDs, scopes, kinds, epochs and metadata | Resolved-key provenance and credential commitments; preserve project identity and existing encodings. |
| Credential commitments and semantic fingerprints | Planning and persistence; preserve the commitment domain and ordering. |
| Programming records, loaded parts and statuses | Persistence and status; a record holds the per-part build digests the status compares. |
| Installation, RF/IP and topology values | Configuration lowering; authored parsing/rendering stays with the project. |

The project crate adds capabilities with two features:

| Features | Available API and dependencies |
| --- | --- |
| None | Shared values, key records and programming records; Serde/JSON compatibility and hashing, without project parsing or filesystem dependencies. |
| `syntax` | Lossless authored parsing, rendering and validation; adds Pest. |
| `storage` (default, includes `syntax`) | Key access/transactions, project snapshots, journals and writer exclusion; adds TOML, filesystem locking and OS randomness. |

Feature gates sit only on the `syntax` and `storage` modules and their root
re-exports. `syntax/` owns authored documents and their parser, renderer and
validator; `storage/` owns key files, project persistence and journal replay.
Shared `model`, `keys` and `state` contain no feature conditions.

The crate retains its existing default API and persisted formats. Key metadata
and records are independent of storage; `KeyStoreError` and `ProjectStoreError`
stay with their storage operations. Shared values keep their existing type
identity, serde tags and fingerprint domains.

Check these
boundaries with isolated downstream consumers, since workspace feature
unification and test-only dependencies can hide unwanted dependencies.
`BusTarget` belongs to the connector API; it does not require the `cli` feature.

## Verification

Run Cargo work serially:

```sh
cargo test -p zweidraehte-project --no-default-features
cargo test -p zweidraehte-project --no-default-features --features syntax
cargo test -p zweidraehte-client --no-default-features
cargo test -p zweidraehte-client --no-default-features --features download
cargo test -p zweidraehte-client --features cli,download,javascript
cargo test -p zweidraehte-commissioning --all-features
cargo test -p zweidraehte-client -p zweidraehte-project -p zweidraehte-editor -p knx-config -p knxproj-tui -p zweidraehte-ui
cargo test --workspace --no-run
cargo xtask conformance configuration
```

The configuration suite launches real local DUT processes and requires Unix
socket access. Do not run another Cargo command while it is running: the runner
respawns binaries from `target/`.

Deferred gaps are recorded in the local,
git-ignored `SESSION.md`.
