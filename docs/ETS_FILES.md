# ETS File Formats and Packages

`zweidraehte-ets-files` is the host-side foundation for data exchanged with
ETS. It owns the XML representations and package mechanics; it does not know
how to talk to a KNX device or how a Rust device definition is authored.

This boundary keeps ownership explicit:

```mermaid
flowchart LR
    Definition["Rust device definition"] --> Generator["zweidraehte-knxprod<br/>DSL + generators"]
    Generator --> Content["ManufacturerContent"]
    Imported["Existing ETS files"] --> Files["zweidraehte-ets-files<br/>schema + parser + archives"]
    Content --> Files
    Files --> Store["Project package store (.knxprod)"]
    Store --> Selected["Selected product and catalogue item"]
    Selected --> Plan["zweidraehte-commissioning"]
    Project["project.knx, credentials and programming records"] --> Plan
    Files --> Master["KNX Master Data"]
    Master --> Plan
    Plan --> Engine["zweidraehte-download: build image and execute procedure"]
    Engine --> Bus["Management services implemented by zweidraehte-client"]
```

- `zweidraehte-knxprod` turns Rust definitions into manufacturer XML. Its
  `KnxprodBuilder` retains convenient MTXML and signed `.knxprod` output, but
  delegates XML/package mechanics to this crate.
- `zweidraehte-ets-files` reads, writes, normalizes, preserves, and signs ETS
  files. It is usable without the generator.
- `zweidraehte-project` owns the authored installation and its durable state.
  `zweidraehte-commissioning` resolves products, project settings and credentials.
- `zweidraehte-download` interprets the mask data, builds the image and runs
  the procedure. `zweidraehte-client` supplies the bus connection and device
  management services.

## Modules

| Module | Responsibility |
|---|---|
| `schema` | Serde DTOs, shared KNX namespace parsing, and generation schema versions |
| `master_data` | Shared file/XML acquisition, source identity, exact-generation validation, optional versioned download/cache, and the installation catalog every product compiles against |
| `xml` | Canonical UTF-8 XML serialization with a declaration and two-space indentation |
| `runtime` | Editable product-configuration model, dynamic-page traversal, translations, and baggage lookup |
| `runtime::presentation` | Shared form tree, controls, table cells and serializable page snapshots; no terminal or HTML dependency |
| `product` | Immutable normalized `ProductData`, `ManufacturerContent`, decoded segments, parameter/property locations, communication objects, fixups, security capacities, and load procedures |
| `archive` | Lossless ZIP storage, header-indexed product reading, selected-product assembly, baggage materialization, and the indexed project package store |
| `project` | `ProjectDefinition`, topology placement, validation, and `KnxprojBuilder` |
| `keyring` | Password-protected ETS `.knxkeys` import/export with redacted, zeroizing secret storage |
| `signing` | Converter-key parsing, hashes, signatures, and package creation; compatibility re-exports of schema versions and Master Data sources |

`runtime::Device::from_product` opens an editable configuration from a retained
`Arc<SelectedProduct>`. `evaluate` validates its edits and returns a borrowed
`EvaluatedProduct` containing effective settings, objects, resolved geometry and
the active module roster used to compute it. The resolved `ProductData` owns
that roster (`ProductData::modules()`, in instance-ID order), so geometry and
module procedures cannot come from two lists; `into_product()` transfers it
without cloning. Final allocator arguments come from the same evaluation
when commissioning prepares the download inputs.
The borrow prevents edits from invalidating an evaluation still in use. Raw
`Device::new` remains useful for schema inspection but cannot publish an evaluation.
Commissioning combines that evaluation with installation choices; callers cannot pair
an editor with independently supplied product facts through that checked route.
Its `project::MaterializedDevice::from_parts` also accepts expert-supplied
encoded values without running this evaluator; builder validation cannot
certify their dynamic evaluation. `parameter_description` exposes effective values, defaults, access
and types to presentation consumers.

Interactive previews can use `FormPresentation::snapshot` to obtain a full
navigation tree, one selected page and visible communication objects.
`Device::try_set_parameter_value` validates an individual visible edit and
rolls it back if derivation fails. The values of hidden parameters and inactive
modules stay in the device until `settle_hidden_values` moves them out of it, and
those of parameters that are shown again back in. `with_language` retains those edits while rebuilding
translated presentation; exporting an active programming configuration is a
separate operation. The TUI consumes the same page/control builder but retains
its own navigation, sizing and keyboard commands.

The consuming knxcat repository owns the `tools/knx-form` worker and its
versioned JSON-lines protocol. This crate supplies the shared form engine;
process supervision and browser integration belong to that consumer.

Programming uses `EvaluatedProduct::parameter_overlays()` instead. Its typed
inputs carry storage width, type and source (default, exact reference, base value
or derived output), in application order. Composite IDs retain the concrete
module instance. UI-only controls and inactive module instances are omitted;
hidden legacy/property values and derived outputs remain eligible. Authored
settings export stays independent from these programming inputs.
`procedure_selector(id)` resolves a requested root or module selector and its
dynamic activity, which can differ from editor visibility. Byte encoding,
reference conflicts after encoding, and procedure-language type restrictions
belong to the consumer. In particular, derived overlays replace the first
matching storage entry so property lowering receives the derived value.
Each reference overlay carries a `ReferenceWriteOrder`. When several visible
references share one stored parameter, the download writes each in turn:
untagged references by their `_R-<n>` number, then numerically tagged ones by
tag. The last write supplies the stored value. The download encoder reports
an error if competing references encode different values and neither takes
precedence.

Root objects, base tables without references, and instantiated module objects
share one effective-value resolver. It returns flags and provenance together,
preserves the first visible reference, and applies project overrides by the
resolved object number. Module text interpolation remains instance-specific.
Base and evaluated object flags use the protocol's named `ComObjectFlagFields`
conversion; bit 5 remains uninterpreted until the table realization is known.

### Choosing Master Data

`master_data::MasterDataLoadRequest` loads a parsed document for inspection or
commissioning. Explicit files and XML never fall back.

`master_data::MasterDataInstallation` is the single place that selects the
catalog a product compiles against. An installation starts from its own
catalog: an explicit file, or the newest generation (`KnxSchemaVersion::LATEST`)
from the cache/download. Installing a package offers the package's own
`knx_master.xml`, which the installation adopts only when it is a strictly
higher table version of the installation's project schema. A package for an
older schema keeps the installation's catalog; table versions are numbered per
schema, so they are not compared across schemas. An application or package for
a newer schema fails with `NewerPackageSchema`. The selected catalog depends on
the set of offered documents, not their order.

Product requests (`Product`, or `InstalledProduct` with an explicit
installation file; `MasterDataLoadRequest::for_product` chooses between them)
reuse a catalog already bound to the product, and otherwise select it from an
installation offered that product's package document. Commissioning offers
the packages of every device in the project to one installation, whichever
devices an operation compiles, so a single device and the whole project
compile against the same document. A device outside the operation whose
package does not load, or that the installation refuses, is left out; it
fails only operations that compile it. An installation that imported other
products or projects may hold a newer table than the project's packages
offer. Pass that installation's `knx_master.xml` as the explicit file to
compile against the same document.
The shared loader checks namespace identity, and every parsed `MasterData`
carries the SHA-256 fingerprint of its exact bytes; documents compare equal by
that fingerprint. Commissioning checks its supported schemas during catalogue acquisition.
Its project errors retain this crate's
`MasterDataError` and source chain. Consumers format those causes when
presenting an error instead of replacing them with strings during acquisition.

Package builders retain an owned `master_data::MasterDataSource` and resolve its
exact XML through the same acquisition module, without parsing or rewriting the
bytes they embed. The existing `signing` source/resolver paths are re-exports.
Resolvers now return `MasterDataError`; packaging wraps it in
`SigningError::MasterData`, preserving the error source chain. Local resolution
requires neither signing nor download features.

`zweidraehte_editor::ProductDocument::prepare` readies every product that is
shown for editing. It binds the programming catalog, applies translations and
project settings, and produces one `PreparedProduct`. `ProductEditor::new` and
`ProjectEditor::open_device` install that complete product together, sharing its
Master Data document across editing and compilation and retaining baggage for
later language changes.

## Cargo features

The crate has no default features. The XML schemas, canonical codec, runtime
model, normalized product model, project-document generation, and local
master-data parsing are always available.

| Feature | Adds |
|---|---|
| `archives` | `.knxprod` and `.knxproj` ZIP reading/writing, catalogue indexing, selected-product loading, and reading existing package stores |
| `signing` | RSA signing and verification, signed package creation, and explicit package-store imports; imports report signature mismatches without retaining trust metadata; implies `archives` |
| `knxkeys` | Encrypted ETS keyring parsing and export |
| `javascript` | Product scripts through Boa: parameter calculations and validations, which run only while `Device::try_set_parameter_value` edits a parameter. Without it, such an edit returns an explicit error; defaults and stored projects never need it |
| `master-data-download` | Versioned cache and retrieval from `update.knx.org` |
| `test-fixtures` | Synthetic product builders for downstream compiler tests only |

Consumers should enable only the boundary they use. In particular, parsing
loose MTXML does not require ZIP, HTTP, or RSA dependencies.

Keyring secret storage comes from `zweidraehte-util::secret::SecretBytes`,
enabled through the utility crate's `secrets` feature.
The `knxkeys` feature does not depend on the custom project crate, its parser
or filesystem locking. Secret encoding and encryption remain in this crate.

## Product selection

Use `archive::PackageArchive` to inspect a standalone `.knxprod` without
importing it. It shares the package store's header-only catalogue index and
keeps each `CatalogItem` as a separate choice, including multiple items that
share Product/H2P/AP identities. `load_product(catalog_item_id)` loads that
exact choice; `load_application(id)` requires an unambiguous or absent
catalogue relationship. Neither operation verifies signatures or creates a
store. `KnxprodArchive` remains the eager preservation/editing view; its
catalogue listing delegates to the same index.

`load_product` records the package's bundled Master Data as
`ProductData::package_master_data` without selecting it for compilation; bind
the installation catalog on the returned `SelectedProduct` before
commissioning. `master_data_xml` reads the exact bundled document separately
when needed. Neither method caches inflated members, and unrelated application
bodies are not fully validated.

Standalone indexing defaults to a 512 MiB aggregate expanded-size limit, and
one member may expand to at most 512 MiB.
`from_bytes_with_expanded_size_limit` allows a caller to explicitly accept a
larger multi-product package without changing store-import defaults, per-member
size limits or the other ZIP checks. The aggregate limit describes ZIP members;
it does not bound the memory required to parse and evaluate a selected product.

Both readers use the hardware schema's borrowed catalogue-chain traversal and
AP1/AP2 capability validation. The schema's exact resolver validates only its
selected relation; unscoped resolution checks the whole hardware document.
Package indexing validates every catalogue leaf and additionally requires
complete referenced application members and unique metadata IDs. Those archive
policies stay separate from the shared relationship rules.

Both `PackageArchive::load_product` and `StoredPackage::load_product` return
`product::SelectedProduct`: the parsed application document, normalized `ProductData`,
and selected catalogue/hardware relationship. AP2 absent/present metadata is bound and
bundled Master Data recorded by ETS-files, before product evaluation. Stored
project loading also enforces the leaf's instantiation status; standalone
inspection can read products whose registration blocks project instantiation.
Generated fixtures use `SelectedProduct::from_document` with an explicit
relationship, without duplicating the binding logic.
The checked selection and its relation metadata live in the product module and
are available without `archives`. Archive re-exports retain the loader-facing
API; the neutral owner does not depend on ZIP. Commissioning project handles share the
selection. It lazily retains one immutable runtime definition (program, lookup
tables and default-value templates) shared by untranslated `Device` instances.
Each instance owns its mutable values, derived visibility, module expansion and
bindings. Translated editors build a private definition from pristine text;
translations cannot mutate another editor or the compiler's source document.
Geometry resolution produces an owned `ProductData` per evaluation. Sharing
trades a larger first-instance allocation and retained default templates for
cheaper repeated instances. Dropping an editor does not evict the definition
while its selection remains alive; dropping the selection and its editors
releases it. Translated definitions and evaluated geometry have independent
lifetimes and are not cached across instances.

`ProductError` retains typed diagnostics and their source chains. Its rare
`ApplicationProgram2BindingConflict` stores boxed `current` and `selected`
bindings, keeping ordinary product/archive results compact. Runtime
`ConfigurationError::Product` and the commissioning crate’s `ProductFormat`/`ProductLoad`
variants carry their errors directly, with derived `From` conversions.

All archive readers select one root or nested `knx_master.xml` and reject
multiple candidates when binding product metadata. Catalogue manufacturer
labels may still be indexed from multiple documents; that does not make any
one document authoritative for a selected product. Baggage materialization
shares reference discovery, path checks, and cache publication. Standalone
callers supply a cache directory and own its lifetime; the TUI uses a temporary
directory retained throughout the editor session.

Use `archive::load_program` for loose MTXML and direct `.knxprod` inputs at
generator, editor, inspection, test, and low-level API boundaries.
`ProgramSelection` carries optional catalogue-product and application-program
IDs. The loader rejects missing, ambiguous, or mismatched selectors instead
of silently choosing the first application program.

`LoadedProgram::product_data` and `ProductData::from_knxprod` use the same
product assembly, including authoritative AP2 metadata when available.
`LoadedProgram::product_data` reports `ProductLoadError`, and
`KnxprodArchive::importable_devices` reports `PackageStoreError`, preserving
relationship/index failures rather than representing them as XML parse errors.

Schema namespace parsing is shared by product provenance, Master Data,
package indexing, and signature hashing. Parsing retains any numeric declared
generation; generation (`schema::KnxSchemaVersion`, currently 20–23) and
commissioning keep their own support limits. The former `signing` type paths
remain re-exports.

A live custom project deliberately does not use a loose MTXML path or an
external archive path as product authority. It selects the SHA-256 identity of
an archive already imported into its local store plus one exact
`CatalogItem/@Id`. Resolution then follows the untouched package's catalogue,
Product, Hardware, Hardware2Program, and ordered AP references. That complete
chain is what establishes capabilities such as AP2; an application-program ID
alone is insufficient.

Generated `KnxprodOutput` converts into `product::ManufacturerContent`.
Imported `.knxprod` and `.knxproj` archives can produce the same neutral
manufacturer bundles, so `project::KnxprojBuilder` accepts generated and
imported content uniformly. Devices in the generated ETS `.knxproj` reference
catalogue-product and application-program IDs; the builder validates that
relationship and supports multiple manufacturer directories and topology
areas/lines.

## Project package store

`archive::PackageStore` is rooted at `.zweidraehte/packages` and addresses each
import by the SHA-256 of the original ZIP bytes:

```text
.zweidraehte/packages/
└── sha256-<digest>/
    ├── source.knxprod
    ├── index.json
    └── materialized/            # optional selected-resource cache
```

The compressed source archive is retained under the SHA-256 of its import
bytes, but it is not expanded into a second full tree. Import rejects unsafe
ZIP paths and resource-limit violations, parses `Catalog.xml` and
`Hardware.xml`, and streams only the small declarations needed from referenced
application programs and bundled Master Data. It writes those results to an
unsigned, versioned `index.json`. Opening a stored package reads that small
index; loading a project device inflates and fully parses only the application
program selected by its catalogue leaf. A present directory signature makes
the explicit import stream its members once for hashing, but it does not parse
or persist those payloads outside `source.knxprod`. Plug-ins and unrelated
baggage otherwise stay compressed and untouched. Selected baggage resources
may be materialized into `materialized/` when an editor actually needs them.

The store derives one read-only catalogue tree across all packages. Equal
presentation branches may be coalesced and conflicting revisions remain
separate, but every leaf retains its package digest, CatalogItem ID, Product,
Hardware, H2P, and ordered AP identities. This index is never serialized as a
combined `Catalog.xml`.

Each explicit `.knxprod` import, including a repeat import, checks any
directory signatures against the files they cover. In `Hardware.xml` it
checks declared product and hardware-to-program hashes and their registration
signatures. The hardware-to-program check uses each referenced application's
declared hash. An independent hash of the application body is outside that check.

An otherwise valid unsigned package imports silently. A signature mismatch
produces a notice and the import continues. The catalogue keeps the declared
registration status, even on a mismatch. Reopening the project reads the
stored index without repeating the signature checks.

The store is immutable required project input, unlike the mutable deployment
snapshot, journal, and lock. Back it up with `project.knx`. It may be committed
for reproducibility only when the vendor package's copyright and licence allow
redistribution; secret-bearing `keys.toml` has a separate policy again.

## Archive preservation

`archive::RawArchive` retains every ZIP entry's path and byte payload. Typed
archive views parse known documents on demand, but unsupported XML, baggage,
and auxiliary entries stay opaque. Replacing a known document changes only
that entry; untouched entries remain byte-identical.

An unmodified archive can return its original bytes. Once a signed directory
is dirty, writing requires a caller-supplied `signing::ConverterKey` and
refreshes that directory's signature. The low-level `RawArchive` and typed
archive views do not automatically turn a read into a trust decision;
an explicit `PackageStore` import checks the envelope and registration chain
only to produce mismatch notices. Those checks neither gate catalogue leaves
nor become stored trust metadata. Re-signing edited content with the converter
key produces a new directory signature covering the edited files.

## Signing and secrets

### ETS converter signing key

Legacy product conversion is one use of the **converter key**. In
zweidraehte, the `.knxprod` writer uses it for the registration signatures
in `Hardware.xml` and for the manufacturer directory signature. The
`.knxproj` writer uses the same key for each manufacturer directory and
signs the project directory separately. Editing `0.xml`, for example,
makes the existing project directory signature fail verification.
See the [archive writers](../crates/zweidraehte-ets-files/src/signing/packaging/packager.rs).

Our working interpretation is that the converter key’s main role is tamper
detection. A directory signature lets a reader check whether the signed
files have changed. KNX uses a separate **certification key** for certified
products. For ETS project exports, KNX documents both an integrity
signature and a source signature tied to the exporting ETS license.
The export guide leaves the key used for the integrity signature unnamed.
See [KNX project export](https://support.knx.org/hc/en-us/articles/360020990259-Project-export).

The converter key is a fixed RSA key used by the ETS signing library
`Knx.Ets.XmlSigning.dll`, function
`Knx.Ets.XmlSigning.XmlSigning.GetConverterRsaKey()`. How you extract it
from there is left to you.

Its public modulus and exponent are recorded in
[keys.rs](../crates/zweidraehte-ets-files/src/signing/packaging/keys.rs).
The private components you supply must match that public key.

The example generators explicitly read `converter_key.xml` relative to the
working directory. Place your copy in the repository root when running them
from there. Git ignores this file. Supply the key in .NET `RSAKeyValue`
format, with each component encoded in Base64.

```xml
<RSAKeyValue>
  <Modulus>…</Modulus><Exponent>AQAB</Exponent>
  <P>…</P><Q>…</Q><D>…</D>
  <DP>…</DP><DQ>…</DQ><InverseQ>…</InverseQ>
</RSAKeyValue>
```

The parser reads only `P`, `Q` and `D`. It supplies the public components
from the source and recomputes `DP`, `DQ` and `InverseQ`. If the file is
missing, signing reports `could not read the converter key file at …`.
Plain MTXML generation works without it.

Importing an existing package needs only the public keys. The project
store keeps the original archive byte-for-byte, checks available directory
and registration signatures, and reports mismatches as warnings. See
[Project package store](#project-package-store).

The digest of a directory goes over its files in the order of their names, and
that order is the one of a word sort in Windows: symbols before digits before
letters, with hyphens and apostrophes ignored at first. A name with a character
whose place in it is not known is refused, because the signature would look
right here and wrong in ETS.

### Writing a project

`archive::write_project` makes a `.knxproj` from an `EtsProject` and the
packages of its products:

- `project.xml` and `0.xml` are written in schema 23.
- Application programs are copied byte for byte.
- `Hardware.xml`, `Catalog.xml` and `Baggages.xml` keep the entries in use.
  Those of several packages of one manufacturer become one document, with the
  newest schema among them.
- The Master Data is the newest of all packages.
- With a password, the project directory is an archive of its own with AES-256.
  The signature is over the files as they are without it.

A parameter is in the file when its value is not the declared one, wherever the
value came from: also when the product assigned it, and when it starts with an
`InitialValue`. Without it, whoever opens the file takes the declared value.

### Repackaging products from a project

A `.knxproj` carries every product its project uses, but not as an
importable package. The embedded manufacturer directory has no
`Catalog.xml` and no `RegistrationInfo`, and its hardware is cut down to
what the project instantiates. The `knxprod-repack` utility writes one
converter-signed `.knxprod` per manufacturer directory of a `.knxproj`, a
`.knxprod` or an extracted package directory:

```bash
cargo run -p knxprod-repack -- --key converter_key.xml --out repackaged \
  "Test Project.knxproj"
```

Application programs and auxiliary files are copied byte for byte, including
each program’s declared `Hash`. A vendor’s program hash is a 16-octet digest
that this crate cannot derive, so the declared value feeds the
`Hardware2Program` hashes instead. The declared hardware hashes are checked
against the hash model before anything is signed, and a mismatch is an
error. The `RegistrationInfo` elements become converter-signed `Registered`
ones. Where the source has no catalogue, a one-section catalogue offers each
product with its program relations. Hardware whose relations the export
dropped is left out. Every package is imported into a scratch
[package store](#project-package-store) before it is written.

The result is a converted product. A vendor certification does not survive.
See [repackage.rs](../crates/zweidraehte-ets-files/src/signing/packaging/repackage.rs)
for `repackage_knxprod` and `synthesize_catalogue_xml`.

### Project keyrings

The `.knxkeys` API keeps decrypted passwords, authentication strings, FDSKs,
tool keys, backbone keys, and group keys private. Construct them through the
checked builders and borrow them through accessors. Their diagnostics are
redacted and the owning storage has an explicit zeroization path.

## Verification

Use both feature extremes when changing the foundation:

```bash
cargo test -p zweidraehte-ets-files --no-default-features
cargo test -p zweidraehte-ets-files --all-features
cargo clippy -p zweidraehte-ets-files --all-features --all-targets --no-deps -- -D warnings
```

Archive/signing changes also require generator and project-tool tests.
Changes that can affect normalized product bytes or commissioning inputs require a
fresh `conformance-configuration` run after rebuilding DUTs. Never run another
Cargo command concurrently with a conformance runner.
