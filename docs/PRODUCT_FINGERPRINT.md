# Product programming identity

`ProductData::programming_identity()` exposes a serializable description of a
product’s programming inputs. The serializer writes version 4 for products
with binary restriction parameters and version 3 otherwise. A bound secondary
application has its own identity using the same rule.

The identity covers the exact mask and schema, application identity, load
controls, table locations, communication objects, memory segments, parameter
placements, module definitions and fixups. Optional entries describe inputs
such as a bound factory image, coupler capabilities and RF Multi hardware.
For little-endian parameters it also records which values retain byte order.
The [identity serializer](../crates/zweidraehte-ets-files/src/product/identity.rs)
defines the fields and tuple order. Master Data has a separate SHA-256 digest
over the original XML bytes.

## How commissioning uses it

When computing a [programming status revision](../crates/zweidraehte-commissioning/src/status.rs),
the planner hashes the serialized identity alongside the product document,
the selected Master Data digest and the other project inputs. It uses this
revision to decide whether cached status still applies.

A device’s durable programming record stores different evidence. Commissioning
builds the parts of the device configuration and records their build digests.
It sets secure peer sequence numbers to zero when computing those digests so
ordinary bus traffic does not make the configuration appear stale. A partial
download can also use a recorded image and the download stamp read from the
device. See the [part digest calculation](../crates/zweidraehte-commissioning/src/build.rs)
and [differential download](../crates/zweidraehte-download/src/load/differential.rs).
