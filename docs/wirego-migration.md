# Porting a Wirego dissector to WireBridge

Reference: Quarkslab [Wirego v2.1.0](https://github.com/quarkslab/wirego/releases/tag/v2.1.0), commit [`f97d05552e7e864a3fec9057a18b6c67cf03765c`][source]. This is a source migration, not binary or wire compatibility. The tables describe the migration target; see the [README](../README.md) for supported builds.

## Replace the listener process

1. Keep your parser in Go. In `package main`, import `wb "github.com/IamPierrot/wirebridge-go"`. Keep an empty `func main() {}`. Remove the endpoint, remote listener loop and bridge configuration.
2. In `init`, call `wb.Register(wb.ProtocolSpec{...})` once per protocol. Log registration errors and return; a panic in `init` can take down the host. Supply metadata up front. Registration records the spec; it does not call Wireshark from `init`.
3. Build with `CGO_ENABLED=1 go build -buildmode=c-shared -o my-dissector.so .` using the target host's development headers and libraries. Install the library in the matching EPAN plugin directory, not alongside an active Wirego binding for the same traffic. Restart the host. Rebuild when changing Wireshark major.minor ABI, OS or architecture. The initial target is Linux amd64, Wireshark 5.0 (development host 5.0.1, Go 1.27.5, GCC 16 / Clang 23).

Wireshark now loads the Go runtime and parser in its own process. Keep callbacks short, handle untrusted input and avoid process-wide side effects. The host freezes registration, runs optional setup before native registration and installs bindings at handoff. Capture resets do not reopen registration. Do not retain native handles or rely on a separate process for isolation.

## Go API inventory

The [interface][interface], [runtime][runtime], [command loop][loop] and [relay][relay] are authoritative for this tag. The [older Go package docs](https://pkg.go.dev/github.com/quarkslab/wirego/wirego/wirego) show package-level `Register(listener)` and `ResultsCacheEnable`; neither is the v2.1.0 entry point. The [upstream migration notes][migration] explicitly remove `Setup`.

| Wirego export or `WiregoInterface` method | WireBridge equivalent |
| --- | --- |
| `Wirego`, `New(zqmEndpoint string, verbose bool, listener WiregoInterface) (*Wirego, error)`, `(*Wirego).Listen()` | `Register(ProtocolSpec) error`; no endpoint, verbosity switch or blocking loop. Use Go logging. |
| `(*Wirego).ResultsCacheEnable(bool)` | `ProtocolSpec.Cache` at registration; see cache semantics below. |
| `WiregoInterface` | Replace the seven methods below with spec data and callbacks. Optional `Setup func() error` is a native startup hook, not a packet or capture hook. Do not call EPAN from it. |
| `GetName() string`, `GetFilter() string` | `Name`, `Filter`; supply a distinct protocol identity with `ShortName` for the column default. |
| `GetFields() []WiresharkField` | `Fields []FieldSpec`. Keep `Name` and qualified `Filter`; map `WiregoFieldId` (`FieldId`, formerly `int`) to `ID` (`FieldID`, `uint32`), `ValueType` to `Type`, `DisplayMode` to `Display`. Add `Encoding` and optional `Blurb`. IDs are local to a protocol; filters must be unique. Native field and subtree IDs are private. |
| `GetDetectionFilters() []DetectionFilter` | `Bindings []Binding`. `Name` becomes `Table`, `FilterType` (`DetectionFilterType`) becomes `Kind`. `DetectionFilterTypeInt` (0) + `ValueInt` → `BindingUint` + `Uint` (`uint32`); `DetectionFilterTypeString` (1) + `ValueString` → `BindingString` + `String`. |
| `(DetectionFilter).String() string` | Diagnostic `name=value` only. Do not pass that string or a display-filter expression to `Table`. |
| `GetDetectionHeuristicsParents() []string` | One `HeuristicBinding` per `Parent` in `Heuristics`; choose a unique `Name` and set `Enabled: true` to match the bridge default. |
| `DetectionHeuristic(int, string, string, string, []byte) bool` | `Match func(Packet) (bool, error)` on each binding. Return `false, nil` for a miss. A hit requests dissection; it does not commit a tree. |
| `DissectPacket(int, string, string, string, []byte) *DissectResult` | `Dissect func(Packet) (Result, error)`. Replace a non-match with `Result{}, nil`; use an error for parser failures. |
| `DissectResult{Protocol, Info, Fields}` | `Result` keeps those members. Set `Accepted: true` and `Consumed` explicitly for success. |
| `DissectField{WiregoFieldId, Offset, Length, SubFields}` | `ResultField{ID, Offset, Length, Children}`. Preserve sibling order and payload-relative offsets, including for children. |
| `DissectResultFlattenEntry`, `DissectResultFieldFlatten` | Relay bookkeeping, not parser inputs. Only `Protocol` and `Info` on the entry are exported. Return nested fields directly. |
| `ZMQCommand func(*zmq.Msg) error` | No replacement. The host invokes callbacks directly. |
| `WiregoVersionMajor`, `WiregoVersionMinor`; `WIREGO_VERSION_MAJOR`, `WIREGO_VERSION_MINOR` | The relay reports API **2.0**, matching the [bridge][version] and [protocol][protocol]. The separate [Go constants][constants] say **1.2**. Neither pair selects a Wireshark ABI. |

### Field declarations

Map by name, never by casting enum numbers. The [bridge helpers][helpers] map these codes to Wireshark field types. Wirego used big-endian item extraction; its little-endian command integers did **not** describe payload byte order.

| Wirego `ValueType` (hex) | WireBridge `FieldType` | Wireshark interpretation |
| --- | --- | --- |
| `ValueTypeNone` (01) | `FieldNone` | `FT_NONE` group |
| `ValueTypeBool` (02) | `FieldBool` | `FT_BOOLEAN`, standalone byte |
| `ValueTypeUInt8` (03), `ValueTypeInt8` (04) | `FieldUint8`, `FieldInt8` | `FT_UINT8`, `FT_INT8`, 1 byte |
| `ValueTypeUInt16` (05), `ValueTypeInt16` (06) | `FieldUint16`, `FieldInt16` | `FT_UINT16`, `FT_INT16`, 2 bytes |
| `ValueTypeUInt32` (07), `ValueTypeInt32` (08) | `FieldUint32`, `FieldInt32` | `FT_UINT32`, `FT_INT32`, 4 bytes |
| `ValueTypeCString` (09) | `FieldCString` | `FT_STRINGZ`, include the terminating NUL in the span |
| `ValueTypeString` (10) | `FieldString` | `FT_STRING`, explicit byte length |

`DisplayModeNone` (01), `DisplayModeDecimal` (02) and `DisplayModeHexadecimal` (03) map to `DisplayNone`, `DisplayDecimal` and `DisplayHex` (`BASE_NONE`, `BASE_DEC`, `BASE_HEX`). Use decimal for signed integers, decimal or hex for unsigned integers and no numeric display for other types. Numeric defaults are decimal. `EncodingDefault` lets the SDK choose by type; use `EncodingBigEndian` or `EncodingLittleEndian` for multibyte integers and `EncodingUTF8` or `EncodingASCII` for text. `FieldUint64`, `FieldInt64` and `FieldBytes` extend the reference set.

## Port the packet path

The [bridge][bridge] queried descriptors and enumerated integer, string and heuristic registrations separately. Use actual table names and selectors, e.g. `wb.Binding{Table: "udp.port", Kind: wb.BindingUint, Uint: 9000}`. For strings, verify the table on the target with `tshark -G dissector-tables`; do not assume the example's `bluetooth.uuid` exists. Match selector type and range. A protocol may combine bindings and heuristics.

Both callbacks received `(packetNumber, src, dst, stack, packet)`. Use `p.Number` (`uint32`), `p.Src`, `p.Dst`, `p.Layers` and `p.Data`. The old bridge joined layer filter names with dots; inspect the ordered slice instead of splitting text. `strings.Join(p.Layers, ".")` reproduces that formatting. Check `p.HasPorts` before using `p.SrcPort` or `p.DstPort`. Missing addresses are empty. `p.Visited` signals redissection. Treat the copied payload as read-only. Bound reads by `len(p.Data)` (`CapturedLength`), not `ReportedLength`, which may be larger on a truncated capture.

The [remote][relay] flattened results in preorder with parent indices (−1 for roots). The [C dissector][dissect] fetched columns and individual rows by handle, built the tree and released the handle. The protocol table repeats the same reply frame number for several field members; the implementation sends parent, field ID, offset and length separately. WireBridge validates the whole result before applying it. No handle or release call belongs in your parser.

For acceptance require `0 < Consumed <= p.CapturedLength`. Return `Consumed: len(p.Data)` only when claiming the entire payload. An empty `Protocol` selects `ShortName`; empty `Info` preserves the existing column. An accepted result can have no fields. Rejection leaves both columns and tree alone. Check every field ID and span, including descendants. The [minimal Go example][minimal] uses two bytes for `UInt8` and four for `UInt16`; correct the descriptors or spans rather than copying those widths.

## Cache and redissection

Wirego Go enables reuse by default. Even when disabled, it holds results by packet number until release. The [minimal example][minimal] and [full Reolink example][full] disable reuse; the [light example][light] enables it. Frame number alone cannot distinguish two captures or two sub-buffers of one frame.

WireBridge defaults to **off**. For a deterministic parser, opt in with e.g. `Cache: wb.CachePolicy{Enabled: true, MaxEntries: 256, MaxBytes: 1 << 20}`. Reuse is bounded and scoped to a protocol, capture/configuration generation and matching packet inputs, including frame, metadata and payload. Capture resets invalidate entries. Heuristic dispatch bypasses reuse. Results are copied; a hit skips your callback and an eviction allows it to run again. Leave caching off for stateful parsers unless skipping calls is correct. Make side effects safe on repeated visits even with caching enabled.

## Cross-checks and licensing

The [Python listener][python], [minimal sample][pysample] and [guide](https://blog.quarkslab.com/getting-started-with-wirego.html) add no packet or result members. They use `WiregoField`, `value_str` and `sub_fields`, with integer/string detection tags 1/2 rather than Go's 0/1. Python defaults caching off and its version reply still says 1.2. The [sample README][pyguide] repeats the first field ID for the second field; the source uses separate IDs. These are reference differences, not a Python runtime dependency.

Wirego is a Quarkslab project. Its [root license][license] contains GNU GPL v2. The bridge entry point credits Benoit Girard and Gerald Combs and specifies `GPL-2.0-or-later`; the Python SDK credits Benoit Girard (2024) with the same SPDX license. The audited Go SDK and examples have no separate license grant. This mapping describes behavior independently; it does not import or relicense upstream code. WireBridge's own [MIT license](../LICENSE) does not cover upstream sources or remove obligations when distributing a plugin linked with Wireshark.

[source]: https://github.com/quarkslab/wirego/tree/f97d05552e7e864a3fec9057a18b6c67cf03765c
[interface]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_remote/go/wirego/plugininterface.go
[runtime]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_remote/go/wirego/wirego.go
[loop]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_remote/go/wirego/zmq.go
[relay]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_remote/go/wirego/zmq_relay.go
[constants]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_remote/go/wirego/version.go
[migration]: https://github.com/quarkslab/wirego/blob/v2.1.0/doc/MIGRATING.md
[protocol]: https://github.com/quarkslab/wirego/blob/v2.1.0/doc/PROTOCOL.md
[version]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_bridge/version.h
[helpers]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_bridge/helpers.c
[bridge]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_bridge/wirego.c
[dissect]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_bridge/dissect.c
[minimal]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_remote/go/examples/minimal/wirego_minimal.go
[full]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_remote/go/examples/reolinkcreds/wirego_reolinkcreds.go
[light]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_remote/go/examples/reolinkcredslight/wirego_reolinkcreds_light.go
[python]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_remote/python/wirego.py
[pysample]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_remote/python/examples/minimal/wirego_minimal.py
[pyguide]: https://github.com/quarkslab/wirego/blob/v2.1.0/wirego_remote/python/examples/minimal/README.md
[license]: https://github.com/quarkslab/wirego/blob/v2.1.0/LICENSE
