# Programming Real Devices

The download itself (provider normalization, builds, procedures and the load
and unload tasks) lives in `zweidraehte-download`; [`CLIENT.md`](../CLIENT.md)
describes how the client drives it. This page focuses on project authoring,
credentials, persistence, and operator-facing workflows.

The host tools use the project’s TP1, PL110, RF and KNX/IP topology when
commissioning a device. Table builders cover BCU1, BCU2, System 7, System B
and property-based System 300 devices. Exact profile, extension, and connector capability checks still
apply. Product structure comes from an immutable project-local copy of the
selected `.knxprod`, while mask procedures come independently from
`knx_master.xml`; the project supplies the installation-specific
identity, parameters, object flags, group memberships, medium configuration,
and security policy.
KNX IoT profiles are retained in the Master Data catalog for diagnostics but
cannot be authored or executed by these tools.

```mermaid
flowchart LR
    Product["stored .knxprod + catalogue leaf"] --> Lower["product-aware lowering"]
    Project["project.knx"] --> Lower
    Keys["keys.toml / ETS .knxkeys"] --> Resolve["key resolution"]
    State["journal + snapshot"] --> Resolve
    Lower --> ProjectPlan["ProjectPlanner: borrowed snapshot"]
    Resolve --> ProjectPlan
    ProjectPlan --> Batch["ProgrammingBatchPlan"]
    Batch --> Session["ProjectCommissioningSession: execute / persist"]
    Session --> Task["DeviceLink::perform: Load, Unload, …"]
    Task --> Network["BusNetworkConfiguration"]
    Task --> Device["BusDeviceManagement"]
    Device --> Connection["DeviceConnection"]
    Network --> Bus["KNX bus"]
    Connection --> Bus
```

The project layer is host-only. It does not add code or data to either embedded
stack. `ProjectPlanner` borrows a project snapshot and evaluates each requested
device and required secure peer once. Status, preview and batch planning use
that same configuration, selector values, credentials, SIAT and catalog binding.
The peer scope supplies image inputs without expanding the physical target set.
`ProgrammingBatchPlan` holds each planned device and its download options;
`ProjectCommissioningSession` owns execution and journal updates. It delegates
every physical device operation to the download crate's tasks (`Load`,
`Unload`, `Compare`, `Info`, `Read`, `Reset`), run through a `DeviceLink`,
which reach the device through `BusDeviceManagement` and
`BusNetworkConfiguration` over the existing `DeviceConnection` and
`NetworkManagement` wire implementations rather than a second management
stack.

`project.knx` is the custom `zweidraehte-project` commissioning format, not an
ETS `.knxproj` archive. Generic ETS XML, `.knxprod`, `.knxproj`, `.knxkeys`,
master-data, and signing support live in `zweidraehte-ets-files`; see
[`ETS_FILES.md`](ETS_FILES.md). The download crate owns mask
interpretation, builds and device tasks. The commissioning crate resolves
project inputs and plans each job. The client supplies bus access.

Hardware runs include a mask-0012h BCU1 device, a mask-0020h BCU2 device
running a converted BCU1 application, and an MDT System 7 push button.
The [conformance profiles](../conformance/profiles/README.md) describe the
separate test suites for the full and micro device stacks.

## Connections

Every command that reaches the bus takes exactly one connection:

| Flag | Connection |
| --- | --- |
| `-s`, `--server HOST:PORT` | KNX/IP tunnelling over UDP |
| `--secure-tunnel IA@HOST[:PORT]` | KNX IP Secure tunnelling; user, password and authentication code of tunnelling address `IA` from the keyring, or without `--keyring` from the project's `keys.toml` |
| `--routing IA[@GROUP][%IFADDR]` | KNXnet/IP routing, sending from `IA` |
| `--secure-routing IA[@GROUP][%IFADDR]` | KNX IP Secure routing; backbone key and latency tolerance from the keyring |
| `--device-management [IA@]HOST[:PORT]` | A KNX/IP device itself over a device management connection; with `IA@`, secure with the device's management password from the keyring |
| `--usb[=VID:PID]` | A cEMI USB interface |

Without `--keyring`, `knx-loader` and `knxproj-tui` take the credentials of
a secure tunnel or a secured device management connection from the
project: the IP Secure passwords it holds for its interfaces, as
`export-keyring` would write them. The passwords must be kept as passwords
(see Keys). A tunnelling address an `ip_tunnelling_user` binds opens the
tunnel as that user; the interface's own address opens it as the
management user (user 1), with the management password, on whichever
tunnelling address the interface gives.

`knx-loader interfaces` lists the KNXnet/IP servers that answer a search and
the USB interfaces plugged in; the TUI's interface chooser shows the same
list, and `d` there connects to a KNX/IP device itself.

The TUI and the desktop editor choose the interface themselves unless one was
chosen by hand (in the TUI also by a connection flag). When a task starts, they
search the chosen networks. An interface is used without asking only if one of
these is so:

- its serial number is that of a device of the project;
- somebody confirmed that it belongs to this project.

An individual address is no proof: an installation next door uses the same
ones, and may be on the same network. Of several usable interfaces, those of
the project come before confirmed ones, then the one with the fewest couplers
between it and all devices of the task, then a device of the task itself. The
connection is tried before the first device is touched. Where it fails, because
all tunnels are in use for example, the next interface is tried.

Where none is left, the operator is asked, with the list of the interfaces and
the reason for each one:

| Reason | What it means |
| --- | --- |
| Not known | No device of the project has its serial number |
| Other serial number | It has the address of a project device, but not a serial number the project knows it by: a replaced device, one that was never loaded, or another installation |
| Other address | It is a project device, but has another address than in the project. This is no reason against a device that the task itself loads |
| Credentials | It takes only secure tunnels, and nothing holds a password for it |
| No connection | It did not answer, or has no free tunnel |

An interface chosen this way is used until the queue of operations is empty.
On request it is kept in `.zweidraehte/interfaces.toml` by its serial number,
and not asked about again. After such a choice no other interface is tried in
its place.

An interface that is chosen by hand in the selector or the TUI's chooser is kept
in the same file, by its serial number, and used the next time the project is
opened. One given on the command line goes before it, and is not kept. When an
operation starts, the interface is asked at the endpoint it had, and searched for
if it does not answer there, so it may have got another IP address. If it is not
found, the operation fails: neither another interface of the project nor
the one that has its IP address now takes its place. An interface that tells no
serial number is known by its IP address and port.

A USB interface is asked for its address and serial number when it is plugged
in, and then counts like any other. The system lets several programs open the
same interface, and each gets the answers to the other's requests. So one that
another program has open is not asked. Only Linux says so, and only of programs of
the same user. Nothing is changed in the interface either: one that is not in
cEMI mode says nothing until an operation starts, which sets it to that mode. A USB
interface that tells no serial number is known by its USB port until it is
unplugged, and after that by its model, as long as there is only one of it.
`--usb=PATH` opens exactly one of several; `knx-loader interfaces` has the path
where there are two of one model.

With "Use an IP address" the editor takes a server that no search finds,
because the network passes on no multicast. The server is asked at this address
what it is. One that does not answer can be chosen all the same, for later.
For a project that came from ETS, the dialog offers the tunnelling servers that
ETS used.

An interface is opened over a secure tunnel where the project has
`ip_tunnelling` `secure` for it, or where it says itself that it takes no
other. The credentials are those entered for it, or else those of the ETS
keyring or of the project for its management user. Entered are the user ID, the
password and the authentication code of the device. Without the code, nothing
checks that the interface is the right one. What was entered is forgotten with
the project closed, and never stored. All devices of one task are reached
through the same interface.

Routing is only chosen by hand, in the selector of the editor or with `m` in the
TUI's chooser: a router is one of many in its group, and those of an
installation next door may be in the same one. It takes these values:

- the network of the computer, kept by its name. It is looked up for each
  operation, which fails if the network is gone or down;
- the multicast address, proposed from the KNX IP line above the selected
  devices. The port is always 3671 (03/08/05 §3.6.2);
- the individual address the tool sends from. It has to be free in the project,
  and should be on the KNX IP line, or routers do not pass answers back;
- the security: none, the backbone key of the project, or a key that is entered.
  An entered one is forgotten with the project closed, and has to be entered
  again before the next operation. The time tolerances are
  those of the line with this multicast address.

Routing has no connection that could fail, so a wrong value only shows as
silence. What does not fit the project is therefore said beforehand: a multicast
address of no line or of another one, an address elsewhere, security other than
that of the line, and unknown servers in the same group.

The interface the tool sends through is a device too. Through a USB
interface whose programming mode can be read, the programming-mode search
also asks the interface; an interface found in programming mode takes its
address and RF domain through its local management, without anything sent
over the bus. A USB interface without a programming button can be put into
programming mode by the tool: `--interface-programming-mode` in
`knx-loader`, or `i` at the TUI's programming-button prompt. The tool takes
it out of programming mode again when the wait ends. A device management
connection is a connection to the device loaded, so its address is written
locally without a search. `knx-loader interface-address IA` writes the
address of the selected USB interface or device management device directly,
outside any project.

A USB interface's own application cannot be loaded: that needs the cEMI
transport layer of a local connection, which the USB connector does not
offer. A KNX/IP device's application can, over `--device-management`.

The TUI and the desktop editor reach a KNX/IP device over a connection
to itself from the start, even if an interface was chosen by hand. This needs
no interface and passes no coupler. The device is found by its serial number.
If the project knows none and the operation gives the device its address, it is
the one KNX/IP device in programming mode, whose button has to be pressed before
the operation starts. The connection is secured with the management password
where one is known. Data Secure works over it as over the bus (03/08/09
§2.2.1.4.3).

The operation says which way it takes. It uses the chosen interface, or searches
for one, in these cases:

- the device does not answer, or offers no device management version 2;
- its serial number is not known, and none or several KNX/IP devices are in
  programming mode, or the one in it is another device of the project;
- it has another address than in the project, and the operation gives it none.
  A device that was loaded with a key takes an address only over the bus;
- its address is to be unloaded, or it is readdressed from an address that the
  operator named;
- it secures its management, and its password is not known.

An operation on several devices reaches each KNX/IP device this way. The others
share the interface with the fewest couplers to all of them. Those that another
interface of the project is nearer to go through that one, so an operation can
use several connections, one after the other. The KNX/IP devices come last, as
one of them may be the interface of the others and restarts after its load.
Where the interface was chosen by hand, all go through it.

All connections are tried before the first device is touched. This includes the
operations queued behind the first one: if one of them will need an interface
and the first one needs none, the question comes at the start. Giving no answer
ends the whole queue.

A load whose restart gives the device another IP address, or secures its
management, loses the connection. This is no problem at the end of a load, where
devices restart. The next operation finds the device again.

Over any other connection, a load that has given a KNX/IP device its address and
IP configuration looks for the device by serial number and, if the device offers
device management version 2, loads the rest over a direct device management
connection. A device managed under Data Secure stays on the connection the load
started on.

## Project directory

```text
bench/
├── project.knx
├── keys.toml
├── ets/                         # what only ETS has a use for, if anything
│   ├── project.toml
│   └── files/
└── .zweidraehte/
    ├── packages/
    │   └── sha256-<digest>/
    │       ├── source.knxprod
    │       ├── index.json
    │       └── materialized/    # selected baggage, when needed
    ├── images/
    │   └── <device>/
    │       └── object-3.hex     # what the last download left, per memory area
    ├── interfaces.toml          # interfaces confirmed and chosen, if any
    ├── ets-connections.toml     # how ETS reached the bus, if it did
    ├── snapshot.json
    ├── journal.jsonl
    └── project.lock
```

- `project.knx` is authored desired state. Each device selects one immutable
  package digest and one exact `CatalogItem/@Id`; it never refers to a product
  outside this directory.
- `keys.toml` is the authoritative credential store. Keep it out of
  source control when appropriate.
- `ets/` is there once a project came from ETS or was written for it. See
  [the export](#exporting-to-ets).
- `.zweidraehte/packages/` is required immutable project input. Import keeps
  the original compressed `.knxprod` plus a small derived index, rather than a
  fully extracted mirror. Back it up with `project.knx`. Committing it can make
  the project portable, but a vendor's
  copyright or licence may prohibit redistributing its package, so this is a
  project/legal decision rather than a blanket VCS rule.
- `snapshot.json`, `journal.jsonl`, and `project.lock` are machine-written
  mutable state. Do not edit or merge them. A lock is held for the entire
  mutable bus session.
- `.zweidraehte/images/` holds, for a device whose mask keeps a download
  stamp, the image its last download with parameters left: Intel HEX, one
  file per memory area (`object-N.hex` for an interface object's relative
  memory, `memory.hex` for standard memory), addressed by offset into the
  area. A byte the image does not own is a gap between records; a byte it
  owns only some bits of is in the file whole, and the device's programming
  record lists its address and bit mask. The files
  may hold key material and are readable by their owner only, like
  `keys.toml`. The device's programming record names each file by the
  SHA-256 of its text; a file that is missing or changed voids the record,
  and the next partial download then writes everything again.

Import validates the archive's ZIP structure and resource limits, then records
only catalogue/relation metadata, referenced application declarations, and
manufacturer names from bundled Master Data. Subsequent opens read the index.
Any present directory and registration signing chains are checked during the
explicit import. Mismatches produce non-fatal notices and are not retained in
the catalogue; declared registration status remains visible. Future-use
statuses remain blocked from instantiation.

The catalogue shown by project tools is a virtual read-only tree derived from
all stored `Catalog.xml` files. Identical presentation branches may be
coalesced, but every leaf keeps its package digest and exact Product/H2P/AP
chain. No merged `Catalog.xml` is written, and importing never rewrites or
re-signs the original package members.

Opening, checking, and dry-running a project do not create keys or state. Use
`knx-loader init` to initialize the credential and mutable-state stores with
the same random `state_id`. A mismatch or missing mutable state blocks secure
group sending until explicit recovery.

## Importing an ETS project

`import-ets` makes a project from a `.knxproj`, with its products, keys and
passwords. The project must not exist yet:

```sh
cargo run --release -p knx-config --bin knx-loader -- \
  --project house/house.knx import-ets House.knxproj
```

A protected file needs `--password-file` with its password on the first line.
Of a file with several installations the first one is taken, or the one that
`--installation` names. In `zweidraehte-ui`, "Import ETS project" on the start
page does the same, and so does a `.knxproj` dropped onto the window.

The parameters of a device are given to its product, and the project says what
then differs from the defaults. What the file says of the project, its rooms,
functions, trades and lines, of the interfaces of a device and of its objects
comes along as [the project writes it](#names-rooms-and-group-ranges). What the
project has no place for is listed after the import:

| In the file | In the project |
| --- | --- |
| Values of parameters that others hide | `inactive param` |
| Links, flags and texts of objects that the parameters hide | `inactive object` |
| Ranges other than the main and middle groups | left out, but not their addresses |
| Device whose address another device has too | without an address |
| Segment without a segment coupler | its devices are on the main segment |
| KNX/IP passwords that a device does not use | in `keys.toml`, for when its services are secured |

A value can also be for a parameter that nobody can edit. The tools of some
manufacturers store such values, for example where the tiles of a display are.
They are part of the project like any other, and a load writes them.

The password of the file does not protect the project. Its keys are in
`keys.toml`, which only the user can read. The programming status starts out
empty, as the file does not say what the devices hold: each of them has to be
loaded completely once.

The sequence number of a device is the one of the last secured telegram that came
from it. It is kept for the device and exported again, as in a keyring.

ETS ticks the parts of a device that it has loaded, and takes a tick away when
something is changed that the part is made of. A project keeps the hash of what
was loaded instead. A ticked part is what the device holds, so the import
records the hash of its build at that moment, with the time of the last download.
The status then changes with the project as after a download of its own.

- Nobody has asked the device. The status says that it is according to the
  imported project until the device is loaded or unloaded here. `compare` finds
  out what the device really holds.
- A device that cannot be built offline has no status here. Its ticks are kept
  for an export, for as long as its settings and links stay the same.
- A project with a mistake that stops a download cannot be compared. All its
  devices are then treated like the ones that cannot be built, and the import
  says so.
- A download with ETS after the import is unknown to the project, and one from
  the project is unknown to ETS, until the project is imported or exported anew.

## Exporting to ETS

`export-ets` writes the saved project to a `.knxproj`:

```sh
cargo run --release -p knx-config --bin knx-loader -- \
  --project house/house.knx export-ets House.knxproj \
  --converter-key converter_key.xml --password-file password.txt
```

ETS only takes a file with the right signatures, so this needs the
[converter key](ETS_FILES.md#ets-converter-signing-key). With
`--password-file`, ETS asks for the password on its first line. Without one the
file has to be kept as well as `keys.toml`: it holds every key and password of
the project.

A project that came from ETS goes back as the same one. The import keeps in
`ets/` what the project language has no words for: the identifiers of the
project and its devices, the history, the data of plug-ins and apps, and the
files that were attached. The first export of another project puts new
identifiers there, and later ones use them again. Nothing in `ets/` is needed
to edit or to program the project.

The file has the products that are in use, and nothing else of their packages.
What ETS has no place for is listed after the export:

| In the project | In the file |
| --- | --- |
| `active false` | an ordinary device |
| Routing of a coupler other than by its filter table | left out |
| Longest telegram that was set by hand | left out |
| Acknowledge slots and slow resending of RF Multi | left out |
| External senders | left out |
| Links and settings of an object whose module is switched off | left out |
| KNX/IP password that only its hash is known of | left out |

ETS gets a tick for each part of a device that is up to date, with the time of the
last download, whoever made it. If the devices cannot be compared, because
of a mistake that stops a download for example, the export says so and has no ticks.
What ETS keeps of a device's memory to send only differences goes back to it as well,
until the project loads the device itself. It can have keys in it, so it is among
the private files in `.zweidraehte/`. The interfaces that ETS reached the lines
through are there as well, as they can have passwords in them.

## Project language

These examples use illustrative package digests and catalogue item IDs. For
an installed product, `knx-loader add` writes both values from the leaf you
select in the imported `.knxprod`.

```knx
language "de-DE"

ga kitchen_switch = 1/0/1
ga all_off = 0/0/1

net kitchen_switch : 1.001 {
    name "Kitchen switch"
    security authentication_confidentiality
}

net all_off : 1.001 {
    name "All off"
    security automatic
}

area 1 bench {
    line 1 main {
        medium tp1

        device button {
            product package:"sha256:1111111111111111111111111111111111111111111111111111111111111111"
            catalog_item "example-button"
            address 1.1.10
            serial "00FA:00000001"
            data_secure enabled

            param "M-00FA_A-0001_P-1" = 3

            object 0 {
                on kitchen_switch
                flags {
                    communication true
                    transmit true
                }
            }
        }

        device relay {
            product package:"sha256:2222222222222222222222222222222222222222222222222222222222222222"
            catalog_item "example-relay"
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
```

The durable product value consists of the SHA-256 of the exact imported
`.knxprod` bytes and the exact `CatalogItem/@Id` in that package, never a
filename. Changing the external archive after import has no effect on the
project. The source archive remains authoritative for the selected application
and is read only when that application is needed.

Every packaged XML document retains the KNX project schema from its own
versioned `KNX` namespace. That provenance controls lossless parsing and
schema defaults for the document; it does not select Master Data. Recognized
older product schemas remain valid, and one project or programming batch may
contain products imported from different schema revisions. A namespace-free
or otherwise unprovable product cannot be rescued by a project-side schema
assertion and is not instantiable. Obtain the authoritative package instead of
guessing from `CreatedBy`, `ToolVersion`, the mask version, or Master Data.

Programming resolves one canonical, audited Master Data catalog for the whole
operation, normally the current supported revision or the revision explicitly
selected by the caller. Each device's selected application program names its
mask and programming options; live DD0, the optional management descriptor,
and legacy selectors then choose the exact variant within that catalog. A
missing mask or ambiguous variant fails before mutation. The product and
Master Data schema numbers do not need to match because they version separate
XML documents; identity references, not schema equality, connect them. This is
the same model used when ETS normalizes products imported from mixed source
schemas and performs per-device application and mask lookups against one
project Master Data provider.

### Names, rooms and group ranges

A project can also say what its parts are called and where its devices are.
This text is for the reader. It never reaches a device, and changing it does
not alter a device's programming status.

```knx
group_range 1 "Beleuchtung"
group_range 1/2 "Erdgeschoß"

space building house {
    name "Haus"

    space floor ground {
        name "Erdgeschoß"
        space room kitchen { name "Küche" }
    }
}

area 1 "Wohnhaus" {
    line 1 main {
        medium tp1

        device button {
            name "Taster Küche"
            description "Neben der Tür"
            location kitchen
            product package:"sha256:1111111111111111111111111111111111111111111111111111111111111111"
            catalog_item "example-button"
            address 1.1.10
        }
    }
}
```

Nets, devices and spaces take an optional `name`, `description` and
`comment`. In a net they stand in this order, before `security`. The
identifier after the keyword stays the key by which the rest of the project,
the key store and the mutable state refer to a declaration.

A space is a `building`, `building_part`, `floor`, `room`,
`distribution_board`, `stairway`, `corridor`, `area`, `ground` or `segment`,
and spaces nest in any order. Their identifiers are unique in the whole
project. A device has at most one `location`; naming a space that does not
exist is a warning. `group_range` names a main group or a middle group and
does not require any address in it. The name of an area, line or segment is
quoted unless it is an identifier.

Areas, lines and segments take a `description` and a `comment` too, ahead of
all else in their block, and a group range takes them in braces behind its name.
Everything but a net and a group range can also have a `completion`, which says
how far the work on it has come: `editing`, `finished_design`,
`finished_commissioning`, `tested`, `accepted` or `locked`.

### The project, functions and trades

This is for the reader as well:

```knx
project {
    name "Haus am See"
    number "2026-14"
    contract "A 77"
    completion editing
    start "2026-01-31"
    end "2026-12-24"
    group_address_style three_level
    todo open "Taster beschriften" about "Küche"
    todo done "Leitungen prüfen"
}

trade electric {
    name "Elektro"
    trade light { name "Beleuchtung" }
}

space room kitchen {
    name "Küche"
    number "0.12"
    usage "tag:kitchen"
    default_line 1.1

    function FT-1 kitchen_light {
        name "Deckenlicht"
        on lamp { role "SwitchOnOff" }
        on lamp_status { role "InfoOnOff" name "Rückmeldung" }
    }
}
```

`usage`, the type of a `function` and the roles of its nets are identifiers of
the KNX Master Data. `default_line` is where new devices of the space go.
`group_address_style` is how the project's addresses are meant to be shown; the
source always has them with three levels. Trades nest, and a device can be in
several of them.

A device takes these lines besides:

```knx
trade light
installation_hints "Erst den Rahmen, dann den Einsatz"
broken true

additional_address 1.0.5 { name "Tablet" }
bus_interface 1 {
    name "Visualisierung"
    on lamp
    on lamp_status
}

object 3 {
    name "Deckenlicht"
    function_text "Ein/Aus"
    description "Wippe links"
    type 1.001
}
```

`bus_interface` is a connection that the device offers to computers, by the
number it has in the product: the tunnels on additional addresses count from 1,
and 0 is the connection with the address of the device itself. The nets in it
are what a computer uses through it. They are the one thing here that has an
effect: a coupler has to pass them on, so they are in the filter tables as if
the device were linked with them. An interface with a number other than 0 counts
only while the additional address is set that it is on.

The `type` of an object is a note. Its size and what it can be linked with stay
those of the product.

### Addresses that every coupler passes on

A coupler with `routing filter` passes on the group addresses that the project
needs on both sides of it: those with an active device on each. The coupler of a
sub-segment, which has no `routing`, always does so. It cannot know
of traffic that the project does not describe, such as that of a visualization
or of a device that is not in it. `unfiltered true` has every filtering coupler
pass an address on, whoever is linked with it:

```knx
group_range 1/0 { unfiltered true }
group_range 5 "Visualisierung" { unfiltered true }

ga all_off = 1/2/1
net all_off : 1.001 { name "Alles aus" central true unfiltered true security automatic }
```

On a main or middle group it counts for every address in it, and a net or a
middle group cannot take itself out again. The filter tables and, on media
couplers, the RF tables are built from it, so couplers that it makes a
difference to have to be programmed again. `route_all` and `block_all` are not
affected.

`central true` marks a central function, which a whole house or floor shares.
It is a note for the reader and for editors that copy devices, and never
reaches a device. In a net, both stand between `comment` and `security`.

### Values of the topology

Topology values have scopes which match the KNX resources. An RF domain is a
line value, while RF type and coupler routing policy are device values:

```knx
area 1 ground_floor {
    line 2 radio {
        medium rf
        domain "00:FA:12:34:56:78"

        device radio_coupler {
            product package:"sha256:3333333333333333333333333333333333333333333333333333333333333333"
            catalog_item "example-radio-coupler"
            address 1.2.0
            routing filter
        }

        device window_contact {
            product package:"sha256:4444444444444444444444444444444444444444444444444444444444444444"
            catalog_item "example-window-contact"
            address 1.2.10
        }

        device wall_button {
            product package:"sha256:5555555555555555555555555555555555555555555555555555555555555555"
            catalog_item "example-wall-button"
            address 1.2.11
        }
    }
}
```

Tool-managed classic KNX/IP uses line-scoped routing identity and
device-scoped IP settings:

```knx
area 1 ground_floor {
    line 1 ip_backbone {
        medium ip
        domain "224.0.23.12"
        project_installation_id 42.3
        multicast_latency_tolerance 2000
        sync_latency_fraction 2
        ip_routing secure

        device ip_router {
            product package:"sha256:6666666666666666666666666666666666666666666666666666666666666666"
            catalog_item "example-ip-router"
            address 1.1.10

            ip_assignment fixed
            ip_address "192.0.2.10"
            subnet_mask "255.255.255.0"
            default_gateway "192.0.2.1"
            multicast_ttl 16
            friendly_name "Ground-floor IP router"
            additional_address 1.1.11

            ip_device_management secure
            ip_tunnelling secure
            ip_password_user 1
            ip_tunnelling_user 1 1
        }
    }
}
```

The supported standard overlay is exact: `MV-5705` and `MV-57B0`, on a
profile which resolves medium `MT-5`, use this Object Type 11 configuration,
and so does the KNXnet/IP router `MV-091A`. So does any program loaded on
hardware that says it is IP-enabled, whatever its mask; where the mask does
not place the object, the download finds it by its type (PID 1) and asks
the device to describe the properties it writes.

A KNXnet/IP router is the coupler of the line it serves: it is declared on
that twisted-pair line at address zero and has its KNX/IP side on the line
above, the area's main line or the backbone. It takes the routing multicast
address, the `project_installation_id`, the routing security and the secure
timing from that line and declares the device fields itself:

```knx
area 1 ground_floor {
    line 0 main {
        medium ip
        domain "224.0.23.12"
        project_installation_id 42.3
    }
    line 1 lighting {
        medium tp1

        device line_router {
            product package:"sha256:7777777777777777777777777777777777777777777777777777777777777777"
            catalog_item "example-line-router"
            address 1.1.0
            routing filter

            ip_assignment dhcp
            multicast_ttl 16
            friendly_name "Lighting line router"
        }
    }
}
```

A device has a KNX/IP side when its hardware says it is IP-enabled
(`Hardware/@IsIPEnabled`), whatever its mask. A KNXnet/IP interface on a
twisted-pair line runs a twisted-pair mask, and declares the same device
fields on that line:

```knx
area 1 bench {
    line 0 main {
        medium tp1

        device interface {
            product package:"sha256:8888888888888888888888888888888888888888888888888888888888888888"
            catalog_item "example-ip-interface"
            address 1.0.1
            data_secure enabled

            ip_assignment fixed
            ip_address "192.0.2.5"
            subnet_mask "255.255.255.0"
            default_gateway "192.0.2.1"
            multicast_ttl 16
            friendly_name "Bench interface"
            additional_address 1.0.2

            ip_device_management secure
            ip_tunnelling secure
            ip_password_user 1
            ip_password_user 2
            ip_tunnelling_user 2 1
        }
    }
}
```

Loose application XML binds no hardware and has the side its mask promises.
A device with a KNX/IP side but no KNX/IP line (an interface like this one,
or a router below a line that is not declared `medium ip`) takes the
standard routing multicast address `224.0.23.12` and project and
installation `0.0`, and routes plainly. Where it declares no IP fields, it is loaded without its
IP side, with a warning. A device whose product has no KNX/IP side is
refused with them.

The product's `ApplicationProgram/@IPConfig` decides ownership. `Tool` (the
schema default) requires the complete device block shown above. `Custom`
forbids all `ip_assignment` through `ip_tunnelling_user` fields because its
manufacturer parameters own them; keep the IP line's `domain` and
`project_installation_id`, then configure the product-specific parameters.
An unknown `IPConfig` value fails product-aware lowering.

`project_installation_id PROJECT.INSTALLATION` accepts project `0..4095` and
installation `0..15`; PID 51 stores `(project << 4) | installation` in
big-endian order. `domain` is the routing multicast address written to PID 66.
`multicast_latency_tolerance` is milliseconds (`0..65535`) and
`sync_latency_fraction` is one octet (DPT 5.001); they must agree with the
keyring backbone metadata. A line that declares neither, and a device
without a KNX/IP line, take the KNX IP Secure defaults: 2000 ms and `26`
(10.2 %). Only secure routing writes them (PIDs 95 and 96).

`ip_routing plain` or `ip_routing secure` is the routing security of the
whole KNX/IP line, and a line that declares none routes plainly. Every
router on a line shares one multicast group and one backbone key, so a
device does not choose it: each IP Secure device on a secure line has its
routing secured with the project's backbone key. `generate-keys`, and the
editor on every save, generate that key where an IP Secure device routes
on a secure line and neither the key store nor the keyring holds one. A
device that still declares `ip_routing` is refused with a pointer to its
line.

`ip_assignment dhcp` writes PID 55 value `04h` and forbids `ip_address`,
`subnet_mask`, and `default_gateway`. `ip_assignment fixed` writes value
`01h` and requires all three four-octet values, which become PIDs 60, 61, and
62. `multicast_ttl` must be `1..255`. `friendly_name` accepts at most 30
ISO-8859-1 characters. Compilation trims its ends and NUL-pads PID 76 to 30
elements. PID 64 is read only as live MAC-address scratch; it is not authored
or included in the desired-image fingerprint.

Each `additional_address` must be unique, differ from the primary IA, and be
on the same area and line. `AdditionalAddressesCount` in the product is the
hard PID 53 capacity. The compiler writes the complete capacity and fills
unused two-octet slots with `FFFFh`; a zero capacity means PID 53 is not
touched.

An IP Secure-capable product requires both the `ip_device_management` and
the `ip_tunnelling` policy, each `plain` or `secure`, even when both are
plain; its routing policy is its line's. Secure device management or
tunnelling requires password users dense from `1` through `N`; user 1 is the
management user. Repeat `ip_password_user` for each user. A tunnelling row is
`ip_tunnelling_user USER ADDRESS_INDEX`; it binds one declared password user
to one of the device's individual addresses. Address index 0 selects the
primary IA, and index `N` the `N`th `additional_address`; an index past the
declared addresses is refused. Users and address indices may each occur only
once. Secure tunnelling without a row leaves the device with no tunnel that a
client can open.

A device may declare no more `additional_address` entries than its product's
`AdditionalAddressesCount`, no more password users than `MaxUserEntries`, and
no more tunnelling rows than `MaxTunnelingUserEntries`; each excess is refused
before bus access. The product's `<BusInterface>` elements are not consulted.
Few products declare a `Routing` one, and most secure routers do not; and
the `Tunneling` ones correspond one to one to the product's address slots.

The three service policies configure the target device. Select the tool’s own
connection separately, for example with `--secure-tunnel` or `--secure-routing`.

Use `medium tp1`, `pl110`, `rf` or `ip`. TP1 has no domain. PL110 uses one
byte written as two hexadecimal digits, RF uses six octets, and KNX/IP uses a
multicast IPv4 address and a `project_installation_id`.

A project does not say whether an RF device is an RF Ready or an RF Multi
device: its product does. The hardware relation of a product names how the
device receives and sends on RF (`RFRxCapabilities`, `RFTxCapabilities`). A
program is an RF Multi program as soon as some hardware that uses it receives
or sends other than `Ready`, and its devices are loaded as RF Multi devices.
An `rf_mode` declaration, which earlier project files carried, is rejected.

For an RF Multi program a full download announces the device type (RF medium
object, PID 51 = 1), empties the device's RF Multi tables and tells an end
device to keep receiving RF Ready frames (PID 88 = 0). If the device has yet
to answer in RF Multi, the address stage first tries to set these properties
using plain, connectionless management requests. When the application
procedure finds that PID 51 needs changing, it writes it in a separate
management session. An RF Multi media coupler also receives its coupling mode
(PID 78).

The download builder writes the domain address with the medium configuration.
It writes the RF Multi tables from what it is given
(`TopologyConfiguration::rf_multi`): per group address the slot a device
acknowledges in and the slots it expects, the two tables of a slow resender,
and a media coupler's two.

A device on an RF line keeps what the project knows of it there:

```text
device actuator {
    ...
    rf_retransmitter false
    rf_slow_resender false
    rf_ack_slots {
        light 1
        all_off 2
    }
}
```

`rf_retransmitter` is told to hardware that can retransmit RF frames, and to
no other. `rf_ack_slots` names, per net the device receives in RF Multi, the
slot it acknowledges in, 1 to 63; slot 0 is the media coupler's. The slots are
project state and not derived: a tool gives a receiving device the lowest free
slot of a net when it starts to receive it, so which device holds which number
depends on the order of the edits, and a device whose number changes has to
be loaded again. A slot of a net none of the device's objects is on, or on a
device that is not on an RF line, is an error.

`knx-loader allocate-rf-slots` keeps the slots as a KNX tool does
(`--dry-run` prints what would change). A receiver of a net is an active
device whose hardware works in RF Multi with an object on the net that may
receive: it takes writes, answers reads, takes answers, reads at start, or its
product says it may read; a device that receives nothing in RF counts only for
reading at start or its product's word. Receivers of a net in one RF domain
number their slots apart by how they receive: slowly, fast (with the devices
that only send), or RF Ready frames only. The command keeps every slot a
receiver holds, drops the slot of a net it no longer receives, lets the fast or
slow receivers of that net close the hole (the highest number takes it), and
gives a receiver without a slot the lowest free number of its class, devices
in the order of the project. A 64th receiver of one class is refused. It
rewrites only the `rf_ack_slots` blocks of the changed devices; those devices
and the senders of their nets need loading again. The TUI allocates the same
way whenever it saves a device, and switches `rf_retransmitter` (`R`) and
`rf_slow_resender` (`W`) where the hardware can; its status bar shows them
and the device's slots. Loading never allocates;
a plan (and so `check`) warns about a receiver that lacks a slot for a net it
receives, a slot held for a net the device does not receive in RF Multi, and
two receivers of one class that share a slot of a net. None of them stops a
load.

The tables are read off the device's RF domain: every active device on an RF
segment with the same domain address. Loading one device of a domain
therefore loads the products of all of them, and evaluates their parameters,
because whether an object sends or receives on its net follows from its
effective flags. An object may send when it transmits, answers reads, reads
at start, or its product says it may read (`MayRead`); with no such word, an
object of a device that names no way it sends on RF counts as one that may.
It may receive when it takes writes, answers reads or takes answers.

- A device that receives in RF is told its own slots.
- A device that sends in RF is told, per net it sends on, the slots of the
  other devices that hold one, fast or slow as they receive, and slot 0 for
  the media coupler above its segment where the coupler passes the net. An RF
  Ready device linked to the net, or a coupler that receives RF Ready frames
  only, marks the net as also sent RF Ready. A net only RF Ready devices hear
  has no row.
- A device whose hardware receives fast and sends slowly is the slow resender
  where `rf_slow_resender true` says so, or where it is its segment's coupler
  and no device of the domain says so. It is told the RF Ready senders of the
  domain and, per net one of them sends on, the slots of its slow receivers.
- A media coupler is told, per net it passes (a net with a member on each
  side), who acknowledges what it sends on to RF, and whether it
  acknowledges what an RF sender sends: fast where an RF Multi receiver of
  the domain could have, or a device beyond it receives; slowly where a slow
  receiver could have.

A tool on another medium reaches an RF device through a media coupler, which
is told in which kind of RF frames to send to that device (the two function
properties of its router object, AN186 2.3.3.3). Before the device is searched
for, the way is switched to the frames the device hears; before each round of
the search, to the frames the round asks in, fast first for a device that
receives other than RF Ready frames, the other kind after a round nobody
answered; once the device is found, to the frames it answered in. A device
that answered in RF Multi frames is an RF Multi device already and is not told
its type before the download. Every connection of a task then tells the
coupler the frames the device hears, and the command that wakes a slow
receiver goes out fast, then slowly. A device whose hardware is a coupler is
searched for as a coupler: nothing is switched for it. A coupler that is no
RF Multi coupler has no such control; that fails a download only where it
would have to send anything but RF Ready frames.

A tool on RF in a segment of its own passes its own media coupler first. A
plain RF interface sends RF Ready frames, so an RF Multi coupler of the tool's
is told to send those, both ways before the search and before a task's first
connection to a device not on RF, for frames to one device before every
connection to a device on RF. An RF Multi interface is told the kind of each
frame instead (the cEMI additional information 08h, AN186 3.1.7): fast frames
with its own RF Multi coupler, which is told the same; the frames the device
hears where it sends straight to the device's domain. The client's bus sends
it with every frame once its caller set the interface up as an RF Multi
interface (`KnxBus::set_rf_multi_frames`).

Complete RF Multi commissioning is therefore not available yet, and none of
it has met a device.

A device can be without an `address` until somebody decides on one, and it can
be on no line. It is then declared outside every area, after them:

```text
device spare_button {
    name "Spare button"
    product package:"sha256:1111111111111111111111111111111111111111111111111111111111111111"
    catalog_item "example-button"
    data_secure disabled
}
```

Everything about it can be set but what belongs to a line: its address, and the
additional addresses of a KNX/IP device. It cannot be loaded. Validation warns
about that, and an operation on all devices leaves it out, so the others can be
loaded all the same. Other devices are loaded without it among the senders of
their security tables. Once it has an address, the status of those that receive
secured telegrams from it says that they have to be loaded again. In `zweidraehte-ui` and in the import and export of an ETS project these
are the devices without an address and the unassigned ones. A device that is put
on a line there gets the next free address of that line.

An individual address ending in `.0` denotes a topology coupler. A nonzero
line selects a line coupler; `area.0.0` selects a backbone coupler. Such a
device must declare `routing filter`, `routing route_all`, or
`routing block_all`; ordinary devices may not declare `routing`. For `filter`,
the project includes a group address only when an active project device or
declared external sender exists on each side of the boundary. A line
coupler's secondary side is its exact area and line; a backbone coupler's
secondary side is its area. Inactive devices are ignored. The derived table is
part of the coupler's medium-configuration fingerprint, so changing topology,
membership, or activity makes that configuration stale.

The router configuration and filter-table layout depend on the mask’s
resources and the coupler’s role. See the [router image builder](../crates/zweidraehte-download/src/build/router.rs).

A device on an RF or PL110 line gets its line's domain address with its
individual address: in programming mode before the address, where it
reported another domain, or by its serial number. A device that reported no
domain in programming mode is left as it is, since it cannot be told
whether it has one.

The catalog keeps the exact PL masks `MV-1011` (`1011h`), `MV-1012`
(`1012h`), `MV-1013` (`1013h`), `MV-17B0` (`17B0h`), and `MV-1900`
(`1900h`) for lossless inspection but classifies them as non-executable
Powerline profiles. `MV-1310` (`1310h`) is separately non-programmable because
Master Data declares `ManagementModel="None"`.

`max_apdu` is an optional safety cap, not a declaration of device
capability. The programmer reads `PID_MAX_APDU_LENGTH` when the target has
properties and the local interface supports extended frames; a missing or
invalid property selects the standard-frame value 15. Secure management also
reserves the S-A_Data envelope inside that detected wire limit. Specify, for
example, `max_apdu 32` only to force smaller chunks for a problematic target.

`language` selects the product language for the project. Besides labels,
a product can translate the initial value of a parameter, such as a weekday
name stored on the device. Changing the language can therefore change the
next download for an existing device. Explicit parameter values are preserved.
Products without the selected translation use their default language.
In the TUI, choose the language with `l`/`L` and save with `e`. Selecting
the default removes the language declaration.

`active false` parks a device without deleting its authored configuration.
Omission means active. Project-wide and stale-device operations skip inactive
devices, and inactive devices do not participate in secure-topology or SIAT
derivation. A command which names that device explicitly is a deliberate
override; it can still inspect, unload, or program the parked device without
pulling active devices into the operation as dependencies.

`param` gives a parameter that the device shows a value other than its default.
One that the other parameters hide can have its value kept with `inactive param`:

```knx
inactive param "M-00FA_A-0001_P-2" = 10
```

Nothing is loaded of it, and it is not compared with the product. The editors
write it when an edit hides a parameter with a value, and make it a `param` again
when the parameter is shown.

What is said of an object that the parameters hide is kept in the same way. It is
known by its identifier, as a product can have several objects with one number:

```knx
inactive object "M-00FA_A-0001_O-9_R-2" { name "Ceiling" on kitchen flags { read false } }
```

Nothing is loaded of it, and its links do not count for the security of a net. It
becomes an `object` again when an edit shows it. An edit that hides a linked
object leaves it as `object`, so the device cannot be loaded before the link is
gone or the object is back.

`name` is an optional display label for a net. The identifier stays stable
because it also identifies memberships, group keys, SIAT dependencies, and
deployment state. In `knxproj-tui`, select a group address in the project pane
and press `r` to edit the label.

`on` is the sole primary/sending association. `also on` adds listening
associations. Flags belong to the communication object, not an association,
and layer over product defaults and visible `ComObjectRef` overrides. Each
field is optional: `communication`, `read`, `write`, `transmit`, `update`,
`read_on_init`, and `priority`.

An object with memberships needs exactly one primary. One without any can have
whatever flags it likes; it stays unlinked. `I` without `U`, and traffic flags
with `C = false`, are warnings. All memberships of one object must resolve to
one Data Secure protection mode because PID 61 is per object. A net's DPT is
checked against the payload width of the object, and has to have it. Where the
product has another main type of the same width for it, such as a scene control
(`18`) on a net with scene numbers (`17`), that is a warning. A net may leave
it out (`net kitchen_switch { security automatic }`), and is not checked then.
Both numbers of a DPT have 16 bits and the second one at least three digits:
`1.001`, `12.1200`. The main type alone, such as `13`, says how a value is
encoded and leaves open what it means. From 60000 on they belong to the manufacturers. Only the
product says what such a type is, so its width is not checked, and neither is
that of a text of any length (`24` and `28`).

Security policies are `plain`, `automatic`, `authentication`, and
`authentication_confidentiality`. `automatic` becomes authentication plus
confidentiality when every active managed and declared external participant
uses Data Secure; one insecure participant makes the complete net plain. An
unused automatic net is plain. Saving in the TUI creates a missing project
group key for every effectively secured net unless an imported ETS keyring
already supplies it.

Data Secure capability and enablement are separate. The referenced product's
MTXML `IsSecureEnabled` attribute says whether the application supports Data
Secure; the device's `data_secure enabled|disabled` declaration says whether
this project enables it. Omission defaults to `disabled`. Enabling it for an
unsupported product is an error. Linking a disabled device to an explicitly
secured net is rejected during project validation. Primary and additional
memberships are treated identically.

An unmanaged `external_sender` has no product file to inspect, so
`data_secure enabled` is the operator's assertion that it supports and uses
Data Secure. A disabled external sender is likewise rejected from a secured
net. One communication object still cannot mix plain and protected nets.

## Keys

`keys.toml` separates per-device credentials from group keys and epochs:

```toml
version = 1
state_id = "generated-project-state-id"

[device.button.fdsk]
kind = "fdsk"
encoding = "knx_fdsk"
value = "AD5N5L-N654AA-CAQDAQ-CQMBYI-BEFAWD-ANBYHX"
origin = "device_label"

[device.button.tool_key]
kind = "tool_key"
encoding = "hex"
value = "00112233445566778899AABBCCDDEEFF"
origin = "generated"

[device.button.access_key]
kind = "access_key"
encoding = "hex"
value = "0000BEEF"
origin = "manual"

[project.access_key]
kind = "access_key"
encoding = "hex"
value = "12345678"
origin = "manual"

[group.kitchen_switch]
active_epoch = 1

[group.kitchen_switch.epochs.1]
kind = "group_key"
encoding = "hex"
value = "102132435465768798A9BACBDCEDFE0F"
state = "active"
origin = "manual"

[ip_backbone.backbone_key]
kind = "backbone_key"
encoding = "hex"
value = "2031425364758697A8B9CADBECFD0E1F"
state = "active"
origin = "manual"

[ip_interface.ip_router.device_authentication_code]
kind = "device_authentication_code"
encoding = "hex"
value = "30415263748596A7B8C9DAEBFC0D1E2F"
state = "active"
origin = "manual"

[ip_interface.ip_router.password_hash.1]
kind = "ip_password_hash"
encoding = "hex"
value = "405162738495A6B7C8D9EAFB0C1D2E3F"
state = "active"
origin = "manual"
```

A certificate can be there before its device, or before the project knows the
serial number of the device. It is then stored by the serial number on the
label, and the device that has this number uses it, unless it has a certificate
of its own:

```toml
[certificate.00FA12345678]
kind = "fdsk"
encoding = "knx_fdsk"
value = "..."
origin = "device_label"
```

The label is the only form that such a certificate can have, since the serial
number in it has to be the one it is stored by. A keyring lists devices, so
`export-keyring` includes the certificates that a device of the project uses
and no others.

FDSKs accept 32 hexadecimal digits or a CRC-checked KNX label, with or without
its dashes and in either case. Labels also
carry a serial number; disagreement with `project.knx` or an ETS keyring is an
error. Tool and group keys contain 32 hexadecimal digits. Access keys
contain 8; a device's own access key wins over the project's. Equal project and
keyring values merge; conflicts fail before bus access. Merely supplying a
keyring never copies its secrets into `keys.toml`; `import-keyring` is the
explicit operation for making matching device and group credentials part of
the authoritative project store.

An IP Secure device authentication code and a user's password hash take
either 32 hexadecimal digits, the key itself, or `encoding = "password"`
with the text a person types, from which the key is derived. Only a
password can be handed to another tool: `export-keyring` writes the
passwords it knows, the management password (user 1) and the code with the
device, and each tunnelling user's password with the tunnelling address
it is bound to. A device whose IP device management or tunnelling is
secured gets the code and passwords it lacks generated as random
24-character passwords when `knx-loader add` adds it, the TUI saves the
project, or `knx-loader generate-keys` runs, unless an imported keyring has
IP Secure credentials for it. `generate-keys` is the way for a project
written in a text editor: it generates the IP Secure passwords, the group
keys of the secure nets and the backbone key of secure routing that the
project lacks, leaves out what the `--keyring` given holds, and generates
nothing on a second run.

```toml
[ip_interface.interface.password_hash.2]
kind = "ip_password_hash"
encoding = "password"
value = "q8T3nWm0yZ4cVd7LrB2xKs9h"
origin = "generated"
state = "active"
```

A keyring need not carry a device's FDSK; one taken over from another tool
often has only the tool key. `import-keyring` names every matched device that
then has a tool key and no certificate. Such a device loads under its tool key,
and a load asks for its certificate only when no key the project holds opens
it. But after a factory reset the FDSK is the only key it answers, and
switching its security off needs it: enter the certificate before either. Other
tools ask for it before any key is tried, whenever the project holds none;
this one does not, since a working tool key needs no certificate.

The IP entries also contain exactly 32 hexadecimal digits, but PID 92 and
PID 93 values are already derived 16-byte secrets, not the operator's
Device Authentication Code or password text. Plaintext IP credentials never
enter `project.knx`, `keys.toml`, a public commissioning plan, fingerprints, or
debug output. A direct library caller supplies the same pre-derived values
through `ResolvedIpSecureConfiguration::with_device_authentication_code`,
`with_password_hash` and `with_backbone_key`. Bind that configuration with
`ResolvedKeyMaterial::with_ip_secure` on the `MaterializedDevice`.

An ETS keyring carries plaintext Device Authentication Code and password
fields. Resolution and `import-keyring` derive their stored values with
PBKDF2-HMAC-SHA256, 65,536 iterations and a 16-byte result. The exact salts
are `device-authentication-code.1.secure.ip.knx.org` for PID 92 and
`user-password.1.secure.ip.knx.org` for each PID 93 user. The keyring's binary
backbone key is used directly. Equal derived project/keyring values merge;
conflicts, duplicate differing keyring values, a keyring multicast mismatch,
or a backbone-latency mismatch fail before bus access.

`knx-loader add --fdsk ...` accepts either spelling;
`--device-certificate ...` is its descriptive alias. A certificate supplies
the device serial automatically. Supplying `--serial` as well is allowed only
when both values agree.

If a device has only an FDSK, programming generates and atomically persists a
random tool key before opening the bus. A retry therefore tries the same tool
key first even if the first acknowledgement was lost. Group keys are never
generated by a load; the TUI's save and `generate-keys` generate them.

A group key that is in use can be replaced. The new one gets the next epoch and
becomes the active one, and the previous one is `retired`. Every device that was
loaded with it is then out of date in its group communication, and an update
loads that part only. A device holds one key for each group address, so devices
with the old and with the new key do not understand each other until all are
loaded. The programming record says which of them still have the previous key,
also after a load that failed, and a load of the parameters alone leaves it as
it is. The retired key is deleted once no device in use has it any more.

Use `--keyring FILE` with `--keyring-password` or
`KNX_KEYRING_PASSWORD` to merge a read-only ETS `.knxkeys` export.
To stop depending on that external file, import the entries which match
project devices by serial and project nets by group address:

```bash
knx-loader --project project.knx --keyring project.knxkeys \
  --keyring-password "$KNX_KEYRING_PASSWORD" import-keyring
```

For Tool-managed IP Secure devices, the import also reconciles and persists
the matching backbone key, derived Device Authentication Code, and derived
password hashes for the authored users. Matching uses the project device and
its desired/imported IA; ambiguous or conflicting plaintext sources are an
error. The import also advances managed-device and declared external-sender
sequence observations from the ETS export. It does not import an ETS client
sending counter, because a device `SequenceNumber` is that device's last
observed outgoing value.

The reverse operation exports the active key epoch for every project net,
device tool keys, FDSK/serial certificate components, the single representable
IP backbone key and metadata, and last-valid device or external-sender sequence
observations. The password option may be replaced by
`KNX_KEYRING_PASSWORD`. Existing output files are never overwritten:

```bash
knx-loader --project project.knx \
  --keyring-password "$KNX_KEYRING_PASSWORD" \
  export-keyring --out project-export.knxkeys
```

The project client's own `client_next` is not exported because `.knxkeys` has
no field for it; it remains authoritative in `.zweidraehte/snapshot.json`.
Retired group keys likewise remain in `keys.toml`, while the single active epoch
representable by ETS is exported. A keyring that still has a retired key is no
conflict: the key of the project is used, and an import leaves it alone.
Pre-derived PID 92 and PID 93 values cannot be reversed into the plaintext
Device Authentication Code/password fields required by `.knxkeys`, so export
intentionally omits those device and tunnelling-interface password fields.
Multiple authored IP backbones also cannot be represented by the one keyring
backbone element and make export fail explicitly.

## Sequence numbers and SIAT

Application Layer §5.3.1 gives the client one outgoing sequence counter for
secure management and group communication. Its successor is appended and
fsynced before a protected frame is handed to the transport layer. Authenticated
incoming floors are persisted before plaintext delivery. Imports and sync may
only move floors forward.

A secure management connection performs point-to-point S-A_Sync before it is
exposed to the caller. The only exception is an immediately preceding sync of
the same serial number and key in the same bus session; that result is reused
for two seconds so a SIAT query followed by the download's own connection
does not violate the device's one-second sync-response
rate limit. Persisted counters initialize the channel but do not suppress this
first live agreement. `knx-loader sync` and `recover-state` deliberately force
a new synchronization even when the short-lived cache is fresh. A `T_ACK`
alone proves transport delivery, not secure acceptance.

A batch applies this decision independently per credential. It neither
inserts a project-wide delay nor forces a second sync after querying the same
sender: the immediately following load connection reuses the exact
credential's fresh result.

Managed sender observations are keyed by serial; unmanaged senders are keyed
by IA. A target SIAT is rebuilt completely from effective `C && (T || R || I)`
senders on primary associations, declared external senders, keyring sender
lists, retained live rows, and stored observations. PID 54 stores last-valid,
so an observed sender `next` value is written as `next - 1`. Obsolete rows are
removed. Exact status comparison includes the resulting row identities but
normalizes each row's six-byte last-valid value. That value is monotonic
runtime replay state, so advancing it must not make another device stale.

`knx-loader sync` authenticates with all managed secure devices and advances
local floors. `recover-state` additionally reads PID 59 and every relevant
SIAT. Recovery fails when a required receiver is unavailable unless the
operator supplies a conservative higher `--client-floor`; group sending stays
blocked until recovery completes.

## Commands

Project commands use one installation Master Data catalogue for unbound
products in the operation. `--master-data` supplies the installation file.
Otherwise the resolver uses the newest supported generation from its cache or
download source. It considers the Master Data bundled with each selected
product and retains a catalogue already bound to a product. See the
[selection rules](ETS_FILES.md#choosing-master-data).

Creating a device imports the complete `.knxprod` into the project's immutable
package store and instantiates one leaf from the derived catalogue. `add`
performs both steps, selecting a sole instantiable leaf or offering a choice
when there are several; `--catalog-item` selects an exact leaf non-interactively.
`import-product` imports and lists a package without adding a device; the TUI
exposes the same catalogue choices.
Loose MTXML, an application-program ID without its catalogue relation, and an
external archive path are not accepted as live project sources.

```bash
# Create a blank project plus its matching key and mutable-state stores.
cargo run --bin knx-loader -- --project project.knx init

# Inspect/import a complete package without creating a device.
cargo run --bin knx-loader -- --project project.knx import-product button.knxprod

# Add a device; choose a catalogue leaf interactively, or pass --catalog-item ID.
cargo run --bin knx-loader -- --project project.knx \
  add button button.knxprod --address 1.1.10

# Make a project from a .knxproj, and write one for ETS.
cargo run --bin knx-loader -- --project project.knx import-ets House.knxproj
cargo run --bin knx-loader -- --project project.knx \
  export-ets House.knxproj --converter-key converter_key.xml

# Validate products, keys, DPTs, capacities, and compile every device.
cargo run --bin knx-loader -- --project project.knx check

# Explicitly make matching ETS credentials authoritative project keys.
cargo run --bin knx-loader -- --project project.knx \
  --keyring project.knxkeys --keyring-password "$KNX_KEYRING_PASSWORD" \
  import-keyring

# Export active credentials and device sequence observations for ETS/tools.
cargo run --bin knx-loader -- --project project.knx \
  --keyring-password "$KNX_KEYRING_PASSWORD" \
  export-keyring --out project-export.knxkeys

# Show exact stale/current and recovery state.
cargo run --bin knx-loader -- --project project.knx status

# Offline compile; creates neither keys nor mutable state.
cargo run --bin knx-loader -- --project project.knx load button --dry-run

# Assign the IA and establish secure management only. BCU2, System 7,
# and System B use the serial automatically when the project has one.
cargo run --bin knx-loader -- --project project.knx --usb address button

# Explicit programming-button assignment (required for BCU1).
cargo run --bin knx-loader -- --project project.knx --usb address button --program-ia

# Load the application and medium configuration at the current individual address.
cargo run --bin knx-loader -- --project project.knx --usb load button

# Commission when necessary and then load, as one automatic operation.
cargo run --bin knx-loader -- --project project.knx --usb program button

# Program every device affected by edits since its last successful deployment.
# This includes receivers whose complete SIAT changed because a secure sender,
# primary association, sender IA, or secured-net membership changed.
cargo run --bin knx-loader -- --project project.knx --usb program --affected

# Read addressed product regions.
cargo run --bin knx-loader -- --project project.knx --usb read button --out dumped/

# Unload only the application, retaining IA and secure management.
cargo run --bin knx-loader -- --project project.knx --usb unload button --application

# Return the selected device completely to factory state.
cargo run --bin knx-loader -- --project project.knx --usb unload button --all

# Compare the device with the project without writing anything (exit 1
# when it differs, 2 when it cannot be compared), ask it what it holds, or
# read the parameters its user can change on the device itself.
cargo run --bin knx-loader -- --project project.knx --usb compare button
cargo run --bin knx-loader -- --project project.knx --usb info button
cargo run --bin knx-loader -- --project project.knx --usb read-parameters button

# Restart the device; nothing it holds is erased.
cargo run --bin knx-loader -- --project project.knx --usb reset button

# Switch the device's programming mode on or off, as its button would,
# where its mask's Master Data says the mode is kept.
cargo run --bin knx-loader -- --project project.knx --usb prog-mode button on
cargo run --bin knx-loader -- --project project.knx --usb prog-mode button off

# Synchronise or reconstruct secure mutable state.
cargo run --bin knx-loader -- --project project.knx --usb sync
cargo run --bin knx-loader -- --project project.knx --usb recover-state

# List the interfaces, and give a USB interface its own address.
cargo run --bin knx-loader -- interfaces
cargo run --bin knx-loader -- --usb interface-address 1.1.250
```

`add` accepts exactly the authored topology values; it does not infer them
from a mask family. `--domain` takes two hexadecimal digits for PL110, six octets for RF or an IPv4
multicast address for KNX/IP. The product’s hardware determines its RF mode. `--routing`
accepts `filter|route-all|block-all` for an address-zero coupler. KNX/IP adds
the line flags `--project-installation-id`,
`--multicast-latency-tolerance`, and `--sync-latency-fraction`, plus the
device flags shown above. DHCP replaces the three fixed-address flags. The
three service-policy flags must be supplied together when any IP security
field is present. CLI tunnelling mappings use `USER:ADDRESS_INDEX`, while the
project file renders the same mapping as two space-separated integers.

After loading the product, `add` enforces `IPConfig`: Tool requires the
complete device flag set, Custom rejects it. This means a Custom product still
needs `--medium ip`, its multicast `--domain`, and
`--project-installation-id`, but no `--ip-assignment`/TTL/friendly-name block.

Choose `unload button --application` to retain the network configuration or
`unload button --all` to unload it as well. A complete unload uses the mask’s
unloaded individual address. The task uses a usable serial number when the
device supplies one and otherwise readdresses it in programming mode.

`address` requests the network configuration, including individual addressing.
`load` requests the application and medium configuration at the existing
address. `program` selects the parts that are stale according to the
programming record. `program --full` requests the complete application.
For address assignment, `--program-ia` selects the programming-button path.

A batch programs one device at a time. Each device is replanned from the
latest persisted state right before it runs, so a failure leaves the devices
before it programmed and recorded; the batch is marked visibly inconsistent.
Address-only loads do not depend on group keys or the application build.

AP2 presence is product-package metadata, not something programming discovers
from the bus or infers from the primary application procedure. `Hardware.xml`
declares `Hardware/@HasApplicationProgram2` with an XSD default of `false`.
The selected `Hardware2Program` then binds one or two ordered application
references: the first document is `ProgramType="ApplicationProgram"`; the
second, when present, is `ProgramType="PeiProgram"`. In a System B
`MergedProcedure`, MergeId 3 (AP2 allocation) and MergeId 5 (AP2 data) belong
to that second document. The same pair in the primary document is invalid and
must not be interpreted as AP2.

A selected stored-package leaf supplies the relation. Loose MTXML remains
supported for generators, editors, inspection, tests, and low-level callers;
in those contexts an extracted application may use a sibling `Hardware.xml`
only when it resolves to one unambiguous relation. It is never a live
project's durable product authority. A standalone primary MTXML without either
relation has unknown AP2 status, not known absence, while a standalone
`PeiProgram` is not a complete product. A package-bound product with two
references is built from both documents: the second application program's
part of the procedure is loaded with the first. A product whose second
program was not loaded with it fails before any bus I/O
(`SecondApplicationMissing`), as does a second program with parameters or
objects of its own, which no known product has. A package-bound
one-reference product is authoritatively AP1-only. Reading the fixed Peiprog
object cannot fill this metadata gap.

A partial download (parameters or group communication) reuses the
application the device already holds. The load task checks the device's
application identity first; when the device does not hold the configured
program, a full download replaces the partial one. Where the product asks
before such a download, the load asks the caller first: the CLI goes on only
with `--accept-full-download`, and the TUI asks the operator to confirm it.

Construct each planner from a short-lived snapshot; queued devices are
replanned after preceding results are persisted. A
`ProjectCommissioningSession` owns the project store and lock through journal
updates and final compaction, so a frontend cannot release the lock early.
CLI and TUI use `ProjectProgramming::execute`: it replans each stable target
from the latest persisted state, runs its load or unload task, and records the
result before proceeding. Retained writable security adapters keep the same
lock alive after the session is finished or dropped. The journal fsyncs and
applies one `RecordProgrammingState` per device: the parts the task reports
loaded, the device's address, serial, association row width and loaded key,
each loaded part's build digest and the credentials it carried. A failed load
records what it established before failing. If persisting the record fails,
the batch retains the report and labels the failure `SuccessPersistence`; the
client then attempts to mark the device inconsistent under the same store
guard. There are no dependency-invalidation events: the next status
comparison exposes downstream SIAT changes directly. Do not blindly repeat a
physically completed device; reconcile live state first.

A part is current while the digest of its offline build matches the digest
recorded when it was last loaded. Journals and snapshots written by the
legacy commissioner still load; their deployment evidence is ignored, so every
device starts unknown, while credentials and secure sequence counters remain.

Project `check`, dry-run, and TUI previews build offline from
`ProjectPlanner`/`PlannedProjectDevice`, with the same key material a load
uses. An offline build is never executed; only the load task builds what it
writes, after reading the live device.

## Desktop UI

`zweidraehte-ui` opens one or more projects in a window:

```bash
cargo run -p zweidraehte-ui -- project.knx
```

Without a file it begins with the start page. "New project" there asks for a
name, a folder and the medium of line 1.1, and creates the project with its keys
and state, as `knx-loader init` does.

It shows the project and edits names, descriptions, addresses, rooms and the
like in the properties at the right. `Ctrl+S` saves, `Ctrl+Z` and
`Ctrl+Shift+Z` undo and redo. `Ctrl++` and `Ctrl+-` make everything larger and
smaller, and `Ctrl+0` goes back to the normal size; the settings show the zoom.

Each project is a tab with one or more panes. A pane shows the buildings, the
topology, the group addresses, the trades or the catalog as a tree, and beside
it a table of what is in the selected item. A double click on a row, or `Enter`, goes to what the row
stands for. `Alt+Left` and `Alt+Right` go back and forward, as do the side
buttons of a mouse.

Several rows of a table can be selected: `Ctrl` and a click add a row or take it
away, `Shift` and a click select up to it, `Shift` with the up and down keys
does the same from the keyboard, and `Ctrl+A` selects all. Deleting, unlinking
and dragging then work on all of them, as one step to undo. If it cannot be done
with one of them, nothing is done and the message names that one. A row that the
filter hides is no longer selected along with others.

The properties are then those that all selected rows have, and a change is made
to all of them, as one step to undo. Where they differ, the field says so and
keeps the values until something is entered or chosen. A checkbox that is on for
some of them is switched on for all first. What belongs to one item alone, such
as its name, its address, its serial number and its keys, is not shown, and
neither is information that differs.

The plus in the toolbar adds spaces, areas, lines, segments, devices, groups,
group addresses, functions or trades, whichever go into what is selected in the tree. Where that is
more than one kind, it opens a menu. Any number of them can be added as one
step. Each row of the dialog has a name and a count: "Lamp" three times
becomes "Lamp 1" to "Lamp 3", and "Lamp 08" counts on from there. The numbers
fill the gaps, go behind the highest one, or start at one that is typed. A list
shows what will be added. The identifier in the project file is made from the
name; the name can be changed later, the identifier stays. The trash can or `Delete` deletes what is
selected in the table, or else in the tree. The other mouse button on a tree
node or a table row offers both. A group object is not deleted but unlinked: from
the group address that lists it, or in the table of its device from one of its
group addresses or from all. `Delete` does so where there is only one.

- A group address goes with all links to it. An object that sent to it sends to
  the next address it is linked with. A main or middle group goes with
  everything in it. The group keys stay in the key store.
- A space goes with the spaces in it. The devices in them stay in the project,
  and are in no room then.
- A trade goes with the trades in it. Their devices stay.
- An area or a line can be deleted once no device is on it.
- A device is deleted after a question, since its keys and its programming
  record go with the next save. The coupler of a segment goes with the segment.

Some of what the window edits is there for its readers only, and no device is
loaded with it. An ETS project has the same, so an import brings it along and an
export writes it.

- The root of each tree has the properties of the project: its name, number,
  contract and dates, how far the work has come, and its tasks. "Add task" is
  there too, and the tasks are a table of the project. The style of the group
  addresses is how ETS shows them; here they always have three levels.
- Rooms, lines, devices, group addresses, functions and trades can say how far
  the work on them has come. That and most of what follows are columns that can
  be switched on.
- A space has a number and what it is used for. It can name the line that new
  devices in it go onto, which also counts for the spaces in it that name none.
- A device can be marked as defective, and has installation hints beside its
  comment.
- A function is something that a room does, such as a light. It is below its
  room in the tree, and has a type and a table of its group addresses. Each of
  them can have a role, which the type decides, and a name of its own. The types
  come from the Master Data, as the data types do; without it their
  identifiers are shown. Group addresses typed here have to be in the project.
- Trades group the devices by who looks after them. A device can be in several,
  which its properties say as well.
- A group object can have a name, a function, a description and a data type of
  its own. Where a field is empty, that of the product counts.
- A device that offers tunnels or another connection for a computer has a tab
  "Interfaces", with a name and the group addresses of each, and the names of its
  additional individual addresses.

The catalog has the products of the packages in the project's
`.zweidraehte/packages`, by manufacturer and by the sections of their catalogs.
"Import" copies `.knxprod` files there, and so does dropping them onto the
window. That is not part of undo, and packages cannot be removed here. A product
without an application program, or whose registration has ended, is listed but
cannot be added.

- Devices are added from a line, a segment or a room, where the dialog asks for
  the product, or from the catalog by a double click, `Enter`, the plus, or by
  dragging products onto a line, a segment or a room. The dialog has the line
  and the room that the panes show, and both can be changed there.
- A product goes only onto a line or segment of a medium that its hardware is
  made for. Nothing is added until all products in the dialog have been read.
- The first coupler on a line without one gets device address 0 when gaps are
  filled.
- A segment is added with its coupler, which gives it its medium. A coupler
  whose product data does not say that it can connect a segment is not refused,
  but there is a warning.

The number of an area, a line or a segment and the medium of a line or a segment
are among their properties.

- A new number for an area or a line changes the address of every device in it,
  and the additional addresses of its KNX/IP devices. That is asked about first,
  with a list of the old and the new addresses. Devices that are in use then
  have to be programmed again. The address of an `external_sender` stays, since
  its device is not programmed from here. A number that is taken is refused.
- A new medium brings a domain address that no other line uses, and a KNX/IP line
  its installation values. It is refused while a device on the line or segment
  has hardware for another medium, which is looked up in the product packages.

Some things can be dragged onto others, in the trees and in the tables, also
from one pane to another. `Escape` ends it without a change.

- A group address and a group object are linked by dragging either onto the
  other. The object sends to its first address and only listens to the others.
  The product of the device has to be loaded, and the data types have to fit.
  They also have to where an address is typed, and where a group address that
  has links gets another type. An object of a device whose product is not loaded
  is not checked then; a download refuses it.
  All group addresses of an object need the same protection, and one that has to
  be secured takes only devices with Data Secure. A link against that is refused,
  whether it is dragged or typed, unless it is enough to switch the security of
  automatic addresses off. That is offered in a question that names them,
  also those that have to follow because another object has both, and it is one
  step to undo together with the link.
- A device goes into a room, or into none on "In no room".
- A product of the catalog that goes onto a line, a segment or a room opens the
  dialog that adds devices.
- A space goes into another one, or on the root to the top of the building.
- A group address goes onto a function or an interface of a device, a function
  into another room, a device into a trade, and a trade into another one.
- A selected row takes the others that are selected along. Several group
  addresses are linked with an object in the order the table shows them, so the
  first is the one it sends to if it had none. What is linked or in the room
  already is left out.

Something held over a closed node of a tree opens it.

A group address whose security is automatic is secured while every device on it
uses Data Secure. Its properties say what that comes to at present. An edit that
would take the protection away from such an address, by linking a device without
Data Secure or by switching it off, is made only after a question. When the last
such device leaves, a message names what is secured from then on. An edit after
which the project cannot be saved, because other objects no longer fit, says so.
Undo, redo and the deletion of a device are not asked about, but a message names
what they secure or leave without protection.

The properties have a tab for security where there is something to protect. A
device has its Data Secure there and, if its product has KNX IP Secure, whether
device management and tunnelling are secured. Both need Data Secure, so
switching that off switches them off as well, after a question. Whether routing
is secured is a property of the KNX/IP line, and needs Data Secure in every IP
Secure device on it.

Below that are the keys: certificate, tool key, BCU key, authentication code
and passwords of a device, the group key of a group address, the backbone key
of a KNX/IP line, and the BCU key of the project. They are hidden until the eye
is clicked, and can be copied either way. Keys are stored at once and are not
part of undo.

- What is missing can be entered. Tunnels and the management get their
  passwords with the next save where none were entered.
- A certificate is the text on the label of the device. It has to have the
  serial number of the device, which it fills in where the project has none.
- "Add certificates" among the properties of the project takes many labels at
  once: typed, from a handheld scanner that types, or from the QR codes in image
  files or in a pasted image. No device has to be there for them. The table
  "Device certificates" of the project lists all, with the device of each.
- Certificates, BCU keys, authentication codes and passwords can be replaced.
- A tool key can be replaced with one that is typed or generated. The device is
  then shown as one to be programmed, and gets the new key with its next
  download, whatever else that loads. Until then `keys.toml` has the old key
  under `retired_tool_key`, and the download gets into the device with it. The
  old key is deleted as soon as the device has the new one, so that a copy of
  the project from before the change can no longer reach the device.
- A group key can be replaced as well, by one that is typed or generated.
  "Replace and program" gives new random keys to a group address, to several that
  are selected, to a group, or to the whole project. A question names the devices
  that are then programmed, one group address after the other, and those that need
  the new keys in another way: devices that were not programmed at their present
  address yet, software that uses an interface, and external senders. The group
  address names the devices that still have the previous key.
- The backbone key can be replaced by one that is typed or generated. A question
  then names the devices with secured routing and offers to program them, and the
  line names those that still have the previous key. Such a device uses the new
  key as soon as it is written, and not only after its restart, so it cannot be
  given the key over KNXnet/IP routing: the rest of the download would no longer
  reach it. A download that would try is refused before it writes anything. Each
  router has to be reached through its own tunnel, by direct IP, or from its KNX
  line. Until the last one has the new key, `keys.toml` has the old one under
  `retired_backbone_key`. A keyring that was exported before the change no longer
  fits for secure routing.
- The project has buttons that import and export a keyring (`.knxkeys`). They
  need a saved project.

The tab "IP" is there for a line on KNX/IP, with the values its routers share,
and for a device whose product leaves its KNX/IP side to the tool: how it gets
its IP address, its name, and the additional individual addresses for tunnels,
which can be filled up with free ones. The domain of an RF or power line, what
a coupler passes on, and the RF functions of a device are in the settings.

A group address can be marked as a central function, and couplers can be told
to always pass it on, as they can for all addresses of a main or middle group.
The address then says which group sees to that. Both are columns of the table
that can be switched on.

The data type of a group address is chosen from a list, which can be searched
by number, text, name or main type. The types come from the newest Master Data
at hand: that of the project's products, or one that was downloaded before.
Nothing is downloaded for the list. A type that is not in it, such as one of a
manufacturer, can be typed as its number.

A device has a tab for its group objects and one for its parameters. Its
product is loaded for them when the device is first shown.

- The properties of a group object have its group addresses, separated by
  commas, of which the first is the one it sends to. An address that the
  project does not have yet becomes a new net. Flags and the priority can be
  changed there as well.
- An object that is linked although the parameters switched it off stays in the
  table with a warning sign. Remove its addresses, or switch it on again, before
  the device is programmed.
- Flags and texts of an object without links stay with the project when the
  object is switched off, and are back when the object is.
- A value that was set for a parameter stays with the project when the parameter
  is hidden, and is back when the parameter is.
- A parameter whose value is not the default has its name in the chosen colour.
  "Highlight changes" makes such parameters yellow, the pages that have them,
  and the flags and priorities of group objects that were changed. It stays on
  until it is switched off.
- The other mouse button on a parameter opens a menu that names its default and
  resets it. On a page it resets everything on that page and the pages in it.
  "Default values" resets the page in sight or the whole device.
  Each of these is one step to undo.
- The field above the pages finds parameters by their names and those of their
  pages: every word has to be in one of them. The tree then has only the pages
  with something in them and how many, and the parameters have a frame. `Escape`
  brings the whole tree back.
- A number or a text is entered when its field is
  left or with `Enter`; `Escape` drops what was typed.
- The texts of a product come in the language of the project. Where the project
  names none, they come in the language of the window if the product has it.

The expert mode, switched on in the settings, adds three tabs to a device.
They show what a download would do, planned from the inputs a real one uses:
the keys of the project, the other devices and the last known state. The device
is not asked, so a real download may find that it can leave some of it out.
Each tab can show the full download or one of the partial ones.

- **Memory** has the segments with the program data and the tables in them,
  their octets, and a list of everything a segment holds. A click on an octet
  selects the parameter, the table row or the pointer it belongs to, and a
  click in the list marks the octets. Two dots stand for an octet that is not
  written. An octet that differs from the last download is underlined.
- **Tables** has the address, association and group object tables, the filter
  table of a coupler and the Data Secure tables, with the meaning of each row.
- **Load procedure** has the steps in their order, each with its attributes, the
  octets it sends and the services it takes on the bus.

The services come from running the load procedure against an assumed device
instead of the real one. The assumed device accepts everything, holds none of
the data yet, and has what the procedure compares it with. Where frames may be
long, they are taken to be as long as those of the last connection to the
device, or as long as they can be if there was none. A real load can differ:

- It leaves out what the device turns out to hold already.
- It splits a service that does not fit a telegram, and reads a verified write
  back where the device does not check it by itself.
- It identifies and checks the device before the procedure, which is not shown.
- An object can have another index than the assumed one. The address of memory
  that the device allocates is never known, so such memory is shown by its load
  state machine and the offset in it.

A double click on a table row or a step goes to its octets in the memory. Keys
are hidden until "Show keys" is ticked. A plan is made again after each edit,
and the one before stays in sight until then.

The buttons at the top right of a pane split it below or to the right, or
close it. Every pane can be split again as long as there is room, and the
bars between panes can be dragged. How the panes are arranged is not kept
between runs.

A click on the header of a table sorts by that column, and dragging it puts the
column in another place. The other mouse button opens a menu there, which hides
and shows columns, fits their widths to the contents, and brings the default
columns back. Some columns, such as comments and identifiers, are hidden until
they are chosen there. The choices are kept for each kind of table, and are the
same in all panes and projects.

The arrow in the corner of the properties hides them. A narrow bar stays, with
an arrow to bring them back and a button for each of their sections.

The settings at the top right of the window choose the language, English or
German, and the light or the dark theme. Both can follow the system. The
reasons of errors and some names of edits are in English only.

The settings also choose a colour. The title bar, the selection and links take
their colour from it in both themes, darker or lighter where the text would be
hard to read otherwise. Icons keep their colours, which say what they stand
for. The settings, the window size and the projects last opened are kept
between runs.

The selector in the toolbar names the interface that operations will use. The
editor searches for interfaces all the time, more often while the list is open.
One that does not answer any more stays in the list for a minute. The list
holds what gives access to a bus, and on request every KNX IP device. Each entry
says whether the project knows it, how many of its tunnels are free, and whether
it takes only secure tunnels; such an entry asks for credentials where there are
none. Below "Automatic" is which interface that would take for the selected
devices. Where it finds none that may be used without asking, a dialog asks for
one and says why.

"Program" in the toolbar and in the menu of a device row works on the selected
devices: address and application, only the changes, the application, the
address, unloading, comparing with the project, device information, reading
parameters that were set on the device, and a restart. "Program all changed
devices" finds out by itself which those are. One device is programmed without a
question. Several devices, and everything that unloads, are asked about first.

Operations run one after the other, and several devices in the order of their
addresses. The project is saved before each one starts. The list of operations
is at the right, in the place of the properties, and shows progress, results and
the steps taken. What an operation asks, such as to press the programming
button, is answered there, and the tab of the project says that it waits.
Operations go on while another project or page is shown. A device that is being
loaded cannot be stopped from the window: an operation ends early only where it
asks something. Closing the project or the window meanwhile is asked about,
since the device may be left without a working application.

The columns `Adr`, `Prg`, `Par`, `Grp` and `Cfg` in the table of devices say
which parts a device holds as the project says them: its individual address, its
application program, its parameters, its group communication and the settings of
its medium. A tick stands for one it does, a dash for one that is to be
programmed, and a question mark for one that is not known. This compares the
project with what was recorded when devices were loaded, and asks no device. It
is calculated again in the background after each edit, and the last status stays
until then. The search folder "Needs programming" in the buildings and in the
topology lists the devices with a dash, and a device leaves it once nothing is
left to be programmed. The properties say the same in words, or why the status
cannot be calculated, and when a load of the device last went through. Loads
made before that was recorded have no date. A device whose settings cannot be
built, for example because a key is missing, has question marks, and the others
keep their status.

A save makes the keys that the project needs and does not have. If the project
was saved with a need for keys and there is no `keys.toml` beside it, the window
says so when it opens the project, and asks before a save or an operation makes
new ones: devices that are programmed already would keep the old keys.

Its tests run without a screen. Two of them draw the themes in every colour
offered and need a graphics adapter, so they have to be asked for. They leave
their pictures in the directory given:

```bash
ZWEIDRAEHTE_UI_PICTURES=/tmp cargo test -p zweidraehte-ui -- --ignored
```

## TUI

`knxproj-tui` is a terminal front end of the `zweidraehte-editor` crate. It uses
the same product and object editors in both modes; only project mode exposes the
programming worker:

```bash
cargo run -p knxproj-tui -- project.knx --device button --usb
cargo run -p knxproj-tui -- product.mtxml
cargo run -p knxproj-tui -- product.knxprod
```

The latter two invocations are product inspection/editor modes. Loose MTXML
and directly opened archives remain useful there, but neither can be saved or
programmed as a live project. Import the complete archive into a project store
and instantiate its catalogue leaf first.

Project mode keeps a navigator on the left. Its upper tree groups every
device by area and line; its lower list shows the project's group-address
nets, DPTs, security policies, and membership counts. Use `Tab` to focus it,
the arrow keys to select an entry, and `Enter` to open a device or inspect a
net. Every edit goes into the in-memory lossless project source at once, so
switching devices does not discard edits; `e` remains the explicit file-save
operation. Confirming a programming or unload operation also runs that same
save first and aborts before bus access if it fails. Status feedback clears
after four seconds to reveal the shortcut
legend again. `Ctrl+Left`/`Ctrl+Right` resizes the horizontal split nearest
the focused pane; with the project navigator focused, `Ctrl+Up`/`Ctrl+Down`
also moves its topology/group-address divider. These are preferred dimensions:
terminal-window resizing temporarily clamps them while preserving enough room
for the editor, and restores them when space returns. Long page, segment,
object, topology, and group-address lists keep the selection in view.

Every active device row includes the `Adr Prg Par Grp Cfg` indicators. Opening
the project displays a read-only progress dialog while a worker loads each
unique selected product once and compiles exact status for every active
device. The complete view is installed atomically after comparing each part's
build digest with the device's programming record; startup never touches the bus.
Every edit of the project, opening another device, saving, and programming
calculate the exact product- and key-aware status of all active devices again.
Every part is built and compared with the device's record, so only parts that
actually differ become gray. An edit makes every status unknown until the
calculation is through. A calculation that fails shows the full error.

Some builds need a device fact which the product archive does not declare,
such as the System B association-row width (the type of the device's
`PID_TABLE`, 03/05/01 §4.3.23). The tool asks it only where it reads or
writes the table: in a load and in a comparison, never while
addressing or in a device info. Until the device has said it, offline builds
assume 2-octet rows, and the TUI shows the width as assumed under the device;
`w` switches the assumption between 2 and 4 octets
(`ProjectEvent::ChooseAssociationEntrySize`). What the device says replaces
the choice. A build that asked the device and got no answer still fails, and
the TUI displays the reason and `Prg? Par? Grp? Cfg?`; separately evidenced
`Adr` status remains known. A missing record never counts as a synchronized
empty image.
The memory preview preserves native allocation boundaries, reserved holes,
per-bit ownership masks, and complete property object selectors, including
their occurrences.

Project mode exposes an add-device catalogue form over every stored package's
virtual `Catalog.xml` tree. The details pane shows the exact package digest,
CatalogItem, Product, Hardware, H2P, ordered AP references, and separate
Product/H2P registration statuses before instantiation. The form then collects
the project-local device ID and individual address. Reopening a project
resolves the stored digest and CatalogItem again and fails if their exact
relation no longer resolves; it never prompts against an external archive or
silently chooses another application.

Press `a` or `+` to open the catalogue. `Up`/`Down` selects a row,
`Left`/`Right` collapses or expands a branch, `Home`/`End` moves to the first
or last row, `Enter` opens the selected leaf, and `Esc` returns or closes the
dialog. Every leaf row includes a package-digest prefix, so two immutable
package revisions which reuse the same KNX IDs remain distinct. Unsigned and
explicitly Unregistered leaves remain selectable; FutureUse leaves remain
visible with their reason but cannot open the form. Product and H2P
registration statuses are shown without signer or package-envelope details.

The add form suggests a unique device ID and the first unused individual
address on the current device's authored area/line. `Tab` changes between the
two fields. The ID must be a project identifier, the address must be unused,
and its area/line must remain the current authored line. Confirmation resolves
the package and CatalogItem again, verifies that the leaf is still
instantiable, binds its exact AP1/AP2 relation, and checks H2P `MediumTypes`
against that line (`MT-0` TP1, `MT-2` RF, or `MT-5` IP). It then inserts only
`product package:"sha256:..."` plus `catalog_item "..."` into the lossless
in-memory project source and opens the new device. No package member is
rewritten, and merely adding the row does not write `project.knx`; use `e` to
persist it (or confirm a programming/unload operation, which saves first).

The parameter editor follows product visibility. Communication-object group
addresses and object-wide flag overrides are edited separately; the table
shows the effective values and whether each came from the product, visible
reference, or project. `s` cycles the selected primary net's policy, and `P`
opens the project/net/masked-key/state dashboard. `d` toggles Data Secure for
the selected device, but refuses products without the capability. `K` opens the masked key
editor for device FDSKs/tool keys and active group-key epochs; entered secret
text is never rendered and each accepted value is written atomically. `p`
opens the programming dialog for the selected device or an explicit
project-wide affected-device operation. Programming a selected device never
silently programs another physical device. If its network/security
configuration changes, secure SIAT consumers are instead marked `Grp` stale.
`A` performs a partial combined operation for every stale active device, and
`u` opens the selected device's unload dialog. `t` offers the device tasks
that write nothing lasting: compare, info, read and restart.

The topology is edited in the navigator. With the project pane focused, the
selected row takes these keys:

| Key | Row | Edit |
| --- | --- | --- |
| `N` | any | a new area |
| `n` | area | a new line (number, name, medium, domain, KNX/IP line values) |
| `n` | line | a new sub-segment; its coupler is then picked from the catalogue |
| Enter | area, line, segment | its form: name, header, and number while nothing depends on it |
| `m` | device | move it to another address and segment |
| `T` | device | a coupler's `routing` and a KNX/IP device's own values |
| `x`, Delete | any | delete it, after `y` |
| `a`, `+` | line, segment, device | add a device there |

A form shows only the fields its other fields call for, and reads them by the
project file's rules. An edit is applied to the draft, with the open device's
unsaved edits staged into it first, only if the result validates; a move, or
the new medium of a line or a segment, is also checked against each product's H2P
`MediumTypes`. Only an empty area, line or segment can be deleted, and a
segment goes with its coupler. A deleted device's keys and programming record
are deleted when the project is saved, so a Data Secure device deleted this
way is reached again only by its FDSK after a factory reset. A device added at
address 0 starts with `routing filter`.

The connection comes from the command line's target flags, or from the
interface chooser that `i` opens. It lists the KNXnet/IP servers and the USB
interfaces that the search in the background finds (`r` searches at once, `a`
lists all KNX IP devices). An operation that asks for an interface opens the
same list; `k` there keeps the interface for the project.
`Enter` connects through the selected interface; `d` connects to a KNX/IP
device itself over a device management connection. While a load waits for
a programming button over USB, `s` switches to the device's known serial
number where there is one, and `i` puts the USB interface itself into
programming mode.

## What the download does

The load task (`zweidraehte_download::Load` run by `DeviceLink::perform`) runs in this order:

1. With a network option, it gives the device its individual address: by the
   serial number the project knows, or by the programming button, after
   checking no other device answers at the address. While it waits for the
   button it asks the caller about once a second whether to go on, switch to
   the known serial number, give up or cancel; the default gives up after
   120 s.
2. For a secure-capable device it reconciles Data Secure: it finds a key the
   device answers to (the last loaded key, the FDSK, the project's Tool Key,
   then any the project had before that and has not loaded over yet), reads Security Mode and switches mode and key to what the project wants.
   Switching security off resets the device, so a partial download becomes a
   full one. A device answering with another serial number than the one last
   loaded is programmed only as an agreed replacement
   (`knx-loader --accept-replacement`, or a prompt in the TUI). Agreeing
   forgets what was recorded of the previous device; the replacement is
   opened by its own FDSK, which the frontend is asked for at once, before
   any key is tried (the project's FDSK is the previous device's), and is
   loaded in full. Without its certificate the load stops. Agreeing also
   gives the device a new tool key, drawn and stored in `keys.toml` before
   the load writes it (the device that left holds the old one), and drops
   the old device's FDSK there; the certificate entered for the new device
   takes its place. A device that does not answer under the last loaded key but
   under another one, as after a factory reset, is not touched before the
   frontend agrees (`knx-loader --accept-unexpected-key`, or a prompt in the
   TUI); the load then writes the project's Tool Key and downloads in full.
   A device that holds the key but continues at a lower sequence number than
   it has already sent, as after a factory reset, is not used either until the
   frontend agrees (`knx-loader --accept-lower-sequence-number`, or a prompt).
   This applies to every task that secures its connection, not only to loads.
   Agreeing gives up part of the replay protection (03/03/07 §5.3.2,
   comparison 1): telegrams recorded from the device could be accepted again
   until the bus connection is closed. The project keeps the higher number,
   so the question comes again as long as the device is behind.
3. It connects, identifies the exact mask, authorizes, reads the serial number
   and, where the mask leaves it to the device, the association-table row
   width. Authorization tries the project's access key, then the unprotected
   key, then asks the frontend for one (`knx-loader --access-key`, or a prompt
   in the TUI). A key the frontend supplies that grants access locks the
   device and is stored in `keys.toml` as the device's access key, replacing a
   stored key the device refused.
4. It runs the pre-download checks: the device's manufacturer must be the
   program's, and a partial download needs the configured application.
5. It builds the image and procedure for the device's live profile and runs
   the procedure, then records the device's programming state.

On a mask with a download stamp (System B), a download that loads parameters
also records a stamp of the device's checksum-protected segments and the
image it put into them. Before the next partial download the stamp is read
back from the device (PID 27 of each stamped object). Where it still
matches, the download leaves out the bytes the recorded image already put
there, and does not touch a load state machine with nothing left to write.
Where the device placed a segment elsewhere than before, the mask's own
procedure ends the partial download; a full download is then needed.

The unload task (`zweidraehte_download::Unload`) reaches the device under the credential it
was last left with, runs the builder's unload procedure and, when the network
configuration is unloaded too, returns the device to its mask's unloaded
address: by serial number where the device reports a usable one, otherwise in
programming mode.

A device whose hardware says it receives slowly in RF Multi
(`RFRxCapabilities="Slow"`) listens for slow frames only while it runs. Every
task asks such a device to receive fast before each connection it opens, for
30 s that every frame to the device starts anew, and tells it to go on for
5 s once the connection is closed (the bidirectional mode time-out, PID 60 of
the RF Medium object, as a function property command without a connection).
On a configurable RF route, the tool first asks for fast reception using Fast
frames. If that request goes unanswered, it selects Slow frames and retries,
then restores Fast frames. Reaching a sleeping receiver depends on the RF
interface or media coupler being able to select that format. See the
[reception sequence](../crates/zweidraehte-download/src/access/reception.rs).

BCU2, System 7 and System B use their mask and product load-state procedures
and table layouts; System B uses property-addressed, device-allocated tables.
Primary memberships lower first, preserving the sending-address convention in
every association-table coding. The builder can refuse an application download
when the mask has no management model, the product requires a plug-in or
external software, or the product's application data cannot be built. These
restrictions depend on the parts being downloaded. Address programming is a
separate stage. See the [refusal conditions](../crates/zweidraehte-download/src/programmability.rs).

## Troubleshooting

- If the build reports that the program does not run on the device's mask,
  check the application's mask version against the device and the compatible
  masks declared in Master Data.
- `project state: identity mismatch` or `recovery required` means secure group
  sending is deliberately disabled; run `recover-state`.
- Programming one device can also require management requests to couplers on
  its path. If its network or security configuration changes, other devices
  that use its SIAT entry can show `Grp` as stale.
  `program --affected` compares every part's build digest with the device's
  programming record and explicitly repairs the global stale set.
  `status` reports the changed components, including SIAT-only changes.
- `parameter ... is not visible` means another product selection owns that
  field or union member.
- Vendor-bundled ETS5 master data may be too old for the parser. Let the
  resolver use the current cache/download instead.
