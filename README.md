# zweidraehte

```text
 o--.  .--.  .--o
     \/    \/
     /\    /\       z w e i d r a e h t e
 o--'  '--'  '--o
```

zweidraehte is a KNX stack written in Rust. You can build firmware for a KNX
device, generate its ETS product data, or use the Linux client to commission
devices from their manufacturers’ `.knxprod` files.

## Client and programming engine

Use the `knx-loader` command line or the `knxproj-tui` terminal editor to work
with a `project.knx` file. The project describes devices, parameters and
group addresses. The download engine combines those settings with the selected
product and KNX Master Data to build the device image and run its load procedure.

`zweidraehte-ui` is a desktop window onto the same project file. It shows a
project, edits its names, addresses, rooms, parameters, group objects, security
and keys, and programs its devices.

The tools can assign individual addresses, commission KNX Data Secure devices,
run full or partial downloads, unload applications and compare a device with
its project configuration. The client connects through cEMI USB interfaces,
KNXnet/IP tunnelling or routing (plain or secure), or a KNXnet/IP device
management connection.

To create an empty project, choose "New project" on the start page of
`zweidraehte-ui`, or run this from the repository root using the
[pinned Rust toolchain](rust-toolchain.toml).

```sh
cargo run --bin knx-loader -- --project lighting/project.knx init
```

The [programming guide](docs/DEVICE_PROGRAMMING.md) walks through adding a
product, choosing a connection and programming a device. For library use, see
the [client and commissioning APIs](CLIENT.md).

The engine has table builders for BCU1, BCU2, System 7, System B and
property-based System 300 devices. It builds coupler filter tables and RF Multi
configuration tables, and can ask a media coupler to change RF frame format
during a download. Products that require a manufacturer plug-in are outside
its scope. The client can assign the connected USB interface its own address.
Loading that interface’s application requires a local transport mode the USB
connector lacks.

## Device stack

The `no_std` device stack provides System B profiles for twisted pair (TP1),
KNX RF and KNX/IP, and a System 7 profile for TP1. A separate experimental
polling stack targets BCU1, BCU2 and System 7 devices on TP1.

The [firmware workspace](firmware/README.md) includes STM32G0, RP2040 and
Linux examples, including Data Secure light switches on TP1 and RF and an
[IP Secure light switch on Linux](firmware/linux/eth_secure_light_switch).
The [device stack guide](DEVICE.md) explains how firmware uses each stack
and follows a button press through both implementations.

## ETS files and product tooling

The [light switch example](examples/devices/src/light_switch) uses the same
Rust parameter and communication object definitions in its firmware and its
ETS product data. Run the generator from the repository root.

```sh
cargo run --bin gen_light_switch_mtxml
```

The generator writes MTXML under `out/LightSwitch2/`. To generate a signed
product package (`--knxprod`) or test project (`--knxproj`), it also needs
KNX Master Data and the
[ETS converter signing key](docs/ETS_FILES.md#ets-converter-signing-key).
When importing a package, the project store checks available directory and
registration signatures and reports mismatches as warnings. See the [product
definition DSL](docs/DSL_REFERENCE.md) for parameters, objects and ETS pages,
and the [ETS file guide](docs/ETS_FILES.md) for packages, keyrings and signing.

## Conformance tests

The repository has hand-written protocol suites, a runner for licensed EITT
XML templates, and a configuration runner that programs simulated devices
through the commissioning API. List the EITT device profiles from the
repository root.

```sh
cargo xtask conformance profiles
```

The [conformance guide](conformance/README.md) explains how to select a suite
and run an EITT profile with locally supplied templates. The project has no
KNX Association certification.

A separate lab loads products on a device simulator and checks what the
download engine sends. In the 9 December 2026 network-load sweep, all 7,029
checkable cases came out as expected, including 42 where the load was refused
or stopped. The sweep used default product parameters and selected security
and topology variants. Of 7,701 planned cases, 534 required a plug-in, 128
used masks outside the lab’s programming scope and 10 lacked verified input
data. The simulator omits physical bus timing. RF Multi still needs testing
with real receivers and media couplers. The lab is a separate private project
and not part of a public source distribution.

## Why the name?

Take one more-or-less public building with a KNX installation, add a
conference full of free-software nerds, and give it a weekend. Of course
somebody found the bus. Of course somebody hooked up to it. Of course the
lights, blinds, and heating had opinions for the rest of the conference.

When a janitor was told what had happened, he looked at the cable and summed
up KNX better than any spec document ever has, in the thickest Eastern
European accent:

> “Zwei Drähte!? Ganze Haus spielt verrückt!” (“Two wires!? Whole house goes mad!”)

That’s where the name comes from.

## License and contributing

zweidraehte is available under [AGPL-3.0-only](LICENSE) or a commercial
license from Netrunner UG. See [licensing](LICENSING.md) for terms and
third-party exceptions. For commercial licensing or KNX development work,
contact <info@netrunner.info>.

Contributors should read the [contribution guide](CONTRIBUTING.md) and
[Contributor License Agreement](CLA.md).
