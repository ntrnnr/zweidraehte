# KNX device stacks

The device stack runs inside the firmware. It receives the configuration
downloaded during commissioning and uses it to exchange group telegrams
when the application runs. For example, a light switch publishes a value
through a communication object. The group address comes from the device’s
commissioned address and association tables, so the same firmware can
control a different light in each installation.

## Choosing a stack

| Stack | Device profiles | How the firmware runs it |
| --- | --- | --- |
| `zweidraehte-device` | System B on TP1, RF or KNX/IP, and System 7 on TP1 | An async runner handles protocol traffic. Application tasks use a `Stack` handle. |
| `zweidraehte-microdevice` | BCU1, BCU2 and System 7 on TP1 | The firmware calls `Microdevice::poll` with received frames and timer ticks, then sends the frames it returns. |

System B on the full stack is the usual starting point for a new product.
Both full-stack families have a Data Secure preset for TP1. System B also
supports Data Secure on RF and combined KNX IP Secure and Data Secure on
IP. The experimental micro stack is for fixed memory maps and firmware
that owns its polling loop.

## Bringing up a full-stack device

A firmware target implements `DeviceDefinition` to specify its descriptor,
parameters, communication objects, link layer, identity and storage.
A preset such as `system_b::Tp1` supplies the protocol layers and management
services for that device family and medium.

At startup, `zweidraehte_device::new` restores any saved configuration and
returns the application handle and runner. The firmware spawns
`Runner::run`. Application tasks can then read parameters, update a
communication object or subscribe to object events. The [device definition
guide](docs/DEVICE_DEFINITION.md#defining-a-new-device) walks through a
new device. The [stack architecture](docs/STACK_ARCHITECTURE.md) follows
a management request through the layers.

## Following a button press

The two STM32 System 7 light switches share their parameters and communication
objects with the [generator that builds their ETS product data](examples/generators/src/bin/gen_light_switch_mtxml.rs).
Their [button logic](examples/devices/src/light_switch/behavior.rs) uses the
downloaded parameters to decide what a press means. In switch mode, the
[full-stack application](examples/devices/src/light_switch/full/app.rs)
publishes a `DPT_Switch` through `Stack::update_object`. The
[micro application](examples/devices/src/light_switch/micro/app.rs) writes
the object value and marks it for transmission. The polling stack checks
pending transmissions on timer ticks.

Compare the [async firmware](firmware/stm32/g0_tp1_system7_light_switch/src/main.rs)
and the [polling firmware](firmware/stm32/g0_tp1_micro_system7_light_switch/src/main.rs)
to see where each handles the UART, the buttons and the stack. To build either
example, run `cargo build --release` in its target directory. The
[firmware guide](firmware/README.md) lists the targets and their provisioning
instructions.
