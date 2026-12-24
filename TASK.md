# TASK.md — Native Wireshark Dissector SDK (C23 + Go/CGO)

## 0. Objective

Build a native SDK with user-facing feature parity with the Wirego dissector framework (not its ZMQ API). Consumers should write Go only, without C, Lua, CMake, or a separate process alongside Wireshark:

```bash
go mod init example.com/my-dissectour
go get github.com/IamPierrot/wirebridge-go@v0.1.0-beta.1
CGO_ENABLED=1 go build -buildmode=c-shared -o my-dissector.so .
```

The resulting plugin must load directly in Wireshark and TShark. An embedded Python SDK sharing the native C core is a later phase; it must not block the Go SDK release.

**Status:** Go Gates A–E and the Go extensions in §10 passed on Linux amd64 with Wireshark 5.0.1. See [build and verification](README.md), [API](docs/api.md), [migration audit](docs/wirego-migration.md) and [benchmarks](docs/performance.md). Python (§11) is out of scope. Publish a version tag only after review and merge.

### Release Scope

| Release | Scope |
| --- | --- |
| v0.1 | Native .so, one protocol, UDP integer binding, basic fields, and end-to-end testing. |
| v0.2 | Every Wirego feature group: metadata, field types, integer/string bindings, heuristics, nested trees, optional cache, and migration. |
| v0.3 | Multiple protocols, hardened runtime, CI/benchmarks, and distribution documentation. |
| v0.4+ | Native extensions: TCP reassembly, Decode As, conversations, expert info, child dissectors; Python backend in a separate phase. |

Versions are planning targets and may change when the maintainer selects a versioning policy. Do not claim untested features.

## 1. Reference Audit and Baseline (P0)

- [x] Read AGENTS.md, inspect the repository, and set the module path to `github.com/IamPierrot/wirebridge-go` in `go.mod`.
- [x] Pin Wirego v2.1.0 and record the commit in [the audit](docs/wirego-migration.md).
- [x] Compare the Go, bridge and reference SDK sources, examples and protocol documentation.
- [x] Inventory exported types, callbacks, field/display modes, detection and lifecycle/cache options.
- [x] Map the native data flow without importing the transport.
- [x] Record component licenses and attribution separately from the repository's MIT license.
- [x] Record Linux amd64, Wireshark 5.0 and the compiler baseline in [README.md](README.md).
- [x] Verify Go, CGO, pkg-config, EPAN headers, libwireshark, libwsutil, TShark and Arch package ownership.
- [x] Establish the module, ignore build artifacts and document the [architecture](docs/architecture.md).

**Acceptance:** A complete API audit table for the pinned commit, verified toolchain versions, documented build dependencies, and no ZMQ dependency.

## 2. Feature Matrix (Wirego Parity)

Based on the Go example source, Go API documentation, public protocol specification, and Python guide. Target names on the right are proposed SDK APIs; the IPC mechanism must not be copied.

| Wirego Feature | Native SDK Target | Priority |
| --- | --- | --- |
| GetName / GetFilter | ProtocolSpec.Name, ShortName, Filter | P0 |
| Setup (if present in the audited revision) | Optional Setup callback, invoked once before native registration | P1 |
| GetFields / WiresharkField / FieldId | FieldSpec, FieldID, C mapping from ID to hf_id/ett_id | P0 |
| ValueType / DisplayMode | FieldType, Display, Encoding, FT_* / BASE_* / ENC_* mapping | P1 |
| GetDetectionFilters integer | Binding with typed uint selector, dissector_add_uint | P0 |
| GetDetectionFilters string | Binding with typed string selector, dissector_add_string | P1 |
| GetDetectionHeuristicsParents | HeuristicBinding with parent table, unique name, and enabled state | P1 |
| DetectionHeuristic | Packet-snapshot callback returning bool; no tree mutation | P1 |
| DissectPacket | Callback accepting Packet and returning (Result, error) | P0 |
| Packet number, src, dst, stack, payload | Packet metadata plus captured/reported lengths and visited flag | P1 |
| DissectResult protocol/info | Result.Protocol / Info, update columns only on acceptance | P0 |
| DissectField offset, length, SubFields | ResultField with recursive Children; native tree | P1 |
| Result release / results cache | C-owned batch result release; optional bounded cache | P1 |
| Utility version/ping | Plugin ABI version, SDK version, internal validation; no ping | P0 |
| New(endpoint) / Listen() / ZMQ transport | Register in init() + host callbacks; remove endpoints/listeners | P0 |
| Python listener API | Python adapter with equivalent public model and no ZMQ | P3 |

Types observed in the Wirego API documentation include none, bool, signed/unsigned 8/16/32-bit integers, C string, and string; display modes include none, decimal, and hexadecimal. Verify the complete enum set at v2.1.0 during Phase 1. Add any additional upstream type to the matrix and test suite. The new SDK must also add 64-bit integers, bytes, and explicit encoding from the typed-fields milestone to support protocols such as MMT.

## 3. Target API (Proposed Contract)

The original proposal below describes the core subset. See [the current API](docs/api.md) for the implemented extensions and limits. No native pointers are public.

```go
// package wirebridge
type FieldID uint32
type FieldType uint16
type Display uint8
type Encoding uint8
type BindingKind uint8

type CachePolicy struct {
    Enabled bool
    MaxEntries int
    MaxBytes int
}

type FieldSpec struct {
    ID FieldID
    Name string
    Filter string // qualified, e.g. mmt.conn_id
    Type FieldType
    Display Display
    Encoding Encoding
    Blurb string
}

type Binding struct {
    Table string
    Kind BindingKind // BindingUint or BindingString
    Uint uint32
    String string
}

type HeuristicBinding struct {
    Parent string
    Name string
    Enabled bool
    Match func(Packet) (bool, error)
}

type ProtocolSpec struct {
    Name string
    ShortName string
    Filter string
    Fields []FieldSpec
    Bindings []Binding
    Heuristics []HeuristicBinding
    Setup func() error // optional, must not call EPAN
    Dissect func(Packet) (Result, error)
    Cache CachePolicy
}

type Packet struct {
    Number uint32
    Src string
    Dst string
    SrcPort uint32
    DstPort uint32
    HasPorts bool
    Layers []string
    CapturedLength int
    ReportedLength int
    Visited bool
    Data []byte // owned copy by default; treat as read-only
}

type ResultField struct {
    ID FieldID
    Offset int
    Length int
    Children []ResultField
}

type Result struct {
    Accepted bool
    Consumed int
    Protocol string
    Info string
    Fields []ResultField
}

func Register(spec ProtocolSpec) error
```

Semantics:

- Public types are defined in internal/model and exposed by the root package as aliases (AGENTS.md Section 4).
- Multiple protocols are supported (Section 8). Duplicate identities, conflicting selectors and registrations after freeze return errors.
- FieldID is unique within a protocol. Registered descriptors are immutable after freeze; globally duplicate filters are not allowed. Protocol long names, short names, filters, and field filters must be valid under EPAN rules.
- Binding table selectors are typed values, not display-filter expressions such as "udp.port == 9000".
- Define constants: FieldNone, FieldBool, FieldUint8/16/32/64, FieldInt8/16/32/64, FieldString, FieldCString, FieldBytes; DisplayNone/Decimal/Hex; EncodingDefault/BigEndian/LittleEndian/UTF8/ASCII according to a compatibility matrix. Never cast Go enums directly to EPAN enums.
- FieldNone is a group/container if its FT_NONE mapping has been verified. Follow the target API for boolean width/masks; do not treat all booleans as uint8.
- Decimal/hex display is allowed only for compatible Wireshark field types. Distinguish NUL-terminated strings from fixed-length strings. Enforce signed/unsigned integer widths.
- Result.Accepted=false: return 0 without mutating columns/tree. Accepted: 0 < Consumed <= caplen for the MVP (zero-length protocols require a separate contract if needed). Malformed/truncated input must be rejected or represented by a classified result/error, never cause a crash.
- Empty Result.Protocol uses the default short name; empty Info leaves the Info column unchanged. An accepted result with no fields still creates a protocol item. Offsets and lengths are relative to the buffer passed to the callback, not the entire raw frame.
- Nested results reference registered descriptor IDs; preserve order and associate child fields with registered subtree IDs. Validate the whole batch before mutating the tree to avoid partial trees on rejection. Enforce depth/count limits and test them.
- Prepare packet metadata snapshots in C. Do not expose raw pointers. Unavailable metadata must use documented zero/empty values.
- Cache is disabled by default and optionally bounded by entries/bytes. Do not cache heuristic results or stateful parsers without explicit opt-in. Keys must distinguish capture, protocol, frame, buffer identity, and pass/configuration generation; do not cache when a safe identity is unavailable.
- Register is startup-only and returns explicit errors for invalid or duplicate registration and registration after freeze. Deep-copy specification metadata/slices; retain callback references in the Go registry. Never perform Wireshark registration from user Go init().
- Do not introduce a MustRegister helper that panics in init() by default. User init panics are not isolated from the host. Publish examples that handle registration errors without crashing Wireshark.

### Intended Example: MMT

After the typed-fields milestone, the example must run using the actual implemented API. Header: Type 1B, ConnID 4B BE, PacketNum 8B BE. This is a project-created fixture, not copied Wirego code.

```go
package main

import (
    "fmt"
    "log"
    wb "github.com/IamPierrot/wirebridge-go"
)

func init() {
    err := wb.Register(wb.ProtocolSpec{
        Name: "MMT Protocol",
        ShortName: "MMT",
        Filter: "mmt",
        Fields: []wb.FieldSpec{
            {ID: 1, Name: "Type", Filter: "mmt.type",
                Type: wb.FieldUint8, Display: wb.DisplayHex},
            {ID: 2, Name: "Connection ID", Filter: "mmt.conn_id",
                Type: wb.FieldUint32, Display: wb.DisplayHex,
                Encoding: wb.EncodingBigEndian},
            {ID: 3, Name: "Packet Number", Filter: "mmt.pkt_num",
                Type: wb.FieldUint64, Display: wb.DisplayDecimal,
                Encoding: wb.EncodingBigEndian},
        },
        Bindings: []wb.Binding{
            {Table: "udp.port", Kind: wb.BindingUint, Uint: 9000},
        },
        Dissect: func(p wb.Packet) (wb.Result, error) {
            if len(p.Data) < 13 {
                return wb.Result{}, nil
            }
            return wb.Result{
                Accepted: true,
                Consumed: len(p.Data),
                Protocol: "MMT",
                Info: fmt.Sprintf("Type: %d", p.Data[0]),
                Fields: []wb.ResultField{
                    {ID: 1, Offset: 0, Length: 1},
                    {ID: 2, Offset: 1, Length: 4},
                    {ID: 3, Offset: 5, Length: 8},
                },
            }, nil
        },
    })
    if err != nil {
        log.Printf("mmt registration: %v", err)
    }
}

func main() {}
```

## 4. Native ABI and One-Command Build (P0)

- [x] Create internal/native/bridge.go with import "C", #cgo pkg-config: wireshark, and C23 flags compatible with the chosen compiler.
- [x] Create internal/native/plugin.c using target headers/export macros. Define plugin_register, version variables, and plugin_describe when appropriate for the target.
- [x] Export the correct symbol names and register a static proto_plugin or the target's required entry structure. Separate the C registration and handoff callbacks.
- [x] Ensure C objects are linked into the c-shared ELF; use a link anchor if the linker removes symbols. internal/native/go_adapter.c uses the generated _cgo_export.h, not a manually copied header.
- [x] Verify Go runtime initialization sequencing: C plugin_register connects the lifecycle only. During the registration phase, invoke an exported Go initialization function to obtain registered descriptors after setup. Do not call main or start a subprocess.
- [x] Implement a C -> Go -> C proof of concept with one protocol and UDP port 9000. The native protocol tree and columns must appear in Wireshark.
- [x] Create a minimal example. Test from an external consumer module using go get or go mod replace against the local module; the consumer must have no .c files and must not run Make/CMake.
- [x] Build and inspect:
  ```bash
  CGO_ENABLED=1 go build -buildmode=c-shared -o demo.so .
  nm -D --defined-only demo.so | grep plugin_
  readelf -d demo.so
  ldd demo.so
  ```
- [x] Default linking succeeds without a linker override on the tested target.
- [x] Install the plugin in the proper personal EPAN plugin directory in an isolated test environment, determined via tshark -G folders. Verify tshark -G plugins and dissect a synthetic UDP capture.

**Gate A:** A consumer builds a .so containing the required ABI symbols; TShark loads the protocol and dissects a packet without ZMQ, IPC, or an additional process. A successful build alone is insufficient.

## 5. Registration Registry and Private Runtime ABI (P0/P1)

- [x] Implement a typed Go registry in internal/registry with validation, deep copying, deterministic iteration, freeze, optional setup, and diagnostics. Do not hold Go locks while invoking user callbacks.
- [x] Define private C-compatible structures in internal/native/bridge.h: fixed-width types/enums/status, pointer+length strings/buffers, protocol/field/binding descriptors, stable registration IDs, and result batches.
- [x] Define an ownership table in docs/architecture.md: C-owned, Go-owned, and borrowed structures; allocator/free pairing, lifetime, and cleanup.
- [x] Snapshot all registration descriptors into C-owned memory before EPAN registration. Registered metadata must remain alive for the lifetime required by Wireshark.
- [x] Implement FieldID -> hf_id/ett_id mapping, initialize registry slots, and validate uniqueness/allocation. Failed registration must not leave a partially configured binding.
- [x] Register protocols, hf_register_info, and subtree IDs in the protoinfo phase; create handles and bind tables during handoff. Verify version-specific native APIs and idempotency.
- [x] Validate protocol filters, display/base/encoding compatibility, field widths, string lengths/NULs, and binding types/ranges. Report unknown tables/parents explicitly instead of blindly calling C APIs.
- [x] Implement callback dispatch by registry ID. Start with one protocol while preserving the ability to introduce multiple protocols. Do not treat the callback's data argument as registration user data without verifying its actual signature.
- [x] Allow lifecycle reset callbacks through the C-owned core interface without requiring Python headers in Go builds.
- [x] Define SDK and bridge contract versions separately from the Wireshark ABI version.

**Gate B:** Protocols and fields are registered dynamically from Go; field filters appear in tshark -G fields; invalid configuration does not crash the host.

## 6. Full Field System and Result Tree (P1)

- [x] Map every field/display type from the Wirego audit to FT_*/BASE_*; add signed/unsigned 64-bit integers and bytes.
- [x] Implement typed encoding mappings and both big- and little-endian encodings. Reject unsupported combinations rather than using incorrect fallbacks.
- [x] Implement the C packet snapshot with captured/reported lengths, metadata, and source buffer. Initially use a safe, owned copy on the Go side.
- [x] Return a single runtime result batch containing status, consumed length, columns, and depth-first flattened fields with parent indexes or an equivalent compact C structure. Use C-owned memory; do not export Go pointers.
- [x] Validate the entire batch in Go and C: overflow, offsets, types, counts, IDs, cycles/depth, parent indexes, widths, and string terminators. Do not apply the tree before successful acceptance/validation.
- [x] Create the protocol root item, update columns at the appropriate time, and add children with proto_tree_add_item and registered subtree IDs. Support repeated field IDs, nested fields, and empty field lists.
- [x] Support tree == NULL and unavailable columns. Do not skip necessary protocol decoding merely because there is no tree.
- [x] Recover from panics in every exported Go callback and convert them to status codes. Catch Wireshark exceptions entirely in C before/after Go calls. Release C buffers on all exit paths.
- [x] Add MMT fixtures with expected field values and a nested-field fixture. Verify -T fields, JSON/PDML fields and nesting, display filters, little-endian data, 64-bit integers, strings, and bytes.

**Gate C:** The typed API and nested fields work on a capture; an accepted result with no fields remains filterable; malformed/invalid results do not crash the host.

## 7. Detection, Metadata, Lifecycle, and Cache (P1)

- [x] Bind integer selectors to uint dissector tables (UDP/TCP ports, EtherType, or other valid tables). Validate table type and selector range; distinguish table names from display filters.
- [x] Bind string selectors through native string tables. Verify at least one real string-table fixture, such as media_type if supported by the target. Do not use bluetooth.uuid if it does not exist in the target version.
- [x] Implement heuristic registration using parent, name, and default enabled state through target APIs. Match callbacks receive the same packet model; false must not affect the tree/columns, while true triggers dissection.
- [x] Support mixed detection methods for the same protocol, prevent duplicate bindings, and verify that unmatched traffic is still handled normally by the parent dissector.
- [x] Expose packet number, captured/reported lengths, source/destination addresses, optional transport ports, protocol/layer stack, and visited flag. Document precisely how the layer stack is constructed using target APIs.
- [x] Hook capture/analysis initialization and cleanup to reset per-capture state/cache without prematurely freeing registration metadata. Verify lifecycle APIs for the target release.
- [x] Implement an optional bounded cache by entries and bytes, disabled by default. Keys include capture generation, protocol, frame, stable tvb identity/range/selector, and configuration generation. Never retain packet pointers or invalid Go/C references. Disable caching when the buffer cannot be identified safely.
- [x] Cache copied immutable results; support cache disabling/reset, release batches after application, and avoid duplicating side effects during redissection. Explicitly define opt-in semantics for stateful user callbacks.
- [x] Test regressions: two captures both starting at frame #1, multiple tvbs/sub-buffers in a single frame, heuristic hits/misses, two-pass tshark, repeated dissection, changed preferences, invalid bindings/tables, and empty payloads.
- [x] Write a Wirego migration guide mapping metadata, descriptors, bindings, and results; replace New/Listen with Register and explain differences in caching, native lifecycle, and ABI.

**Gate D:** Each required Wirego parity row in Section 2 has an implementation, tests, and documentation, or an explicit BLOCKED reason. Do not claim v0.2 feature parity while mandatory groups remain missing.

## 8. Multi-Protocol Support and Hardening (P2)

- [x] Support multiple ProtocolSpec registrations in one Go-built .so, with per-protocol registries, handles, and field namespaces.
- [x] Audit target headers. Use native callback-context APIs if available; if heuristic callbacks have no user data, use C dispatch/trampolines with documented limits, stable slot IDs, and collision tests. Do not guess signatures or generate executable trampolines at runtime.
- [x] Test two distinct protocols in one .so, different UDP ports, the same heuristic parent, and fields sharing IDs across namespaces. Test two independent .so files if the toolchain/runtime allows; document the support matrix. Otherwise support only one Go bundle per process.
- [x] Review memory ownership involving wmem lifetimes, C-owned registry strings, Go GC, and handle disposal. Check for leaks, use-after-free, double-free, malformed packets, and invalid callback results.
- [x] Fuzz pure-Go result validation, buffer parsing helpers, and the registry. Run native sanitizer harnesses when compatible with the toolchain (separately if ASan conflicts with the Go runtime).
- [x] Stress repeated dissection/capture reload, nil trees, exceptions, large packets, bounds, empty strings, and concurrency/reentrancy. Do not promise runtime unloading/reloading.
- [x] Implement minimal logging callbacks/levels with rate limiting; avoid exposing payloads or PII by default.
- [x] Benchmark the baseline copy/batch implementation against a native C reference on the same synthetic fixture. Report packets/sec, allocations, latency, payload/result sizes, and tested platform/version. Do not claim better performance than Wirego without benchmarking.
- [x] Investigate opt-in zero-copy, read-only borrowed buffers only if profiling demonstrates a need. Document lifetime, prohibit retention/goroutines, and add ownership tests. Retain copy mode as the safe default.

**Gate E:** Multi-protocol operation in one bundle is tested, results are deterministic, memory usage is stable, and regression/fuzz tests reveal no critical issues.

## 9. Build, Testing, CI, and Distribution (P0 Throughout, P2 Completion)

- [x] Add unit tests for descriptors, enum mapping, registry freeze, dispatch, cache, and result validation. Run gofmt, go vet ./..., go test ./..., and race testing for suitable Go code.
- [x] Create a reproducible synthetic PCAP generator/fixtures: valid MMT packet, wrong port, truncated/short packet, nested fields, heuristic detection, and string-selector fixture. No external capture is required.
- [x] Run integration tests in an isolated personal plugin directory discovered with tshark -G folders; never modify system plugin paths. Check -G plugins, -G protocols, and -G fields.
- [x] Test example:
  ```bash
  tshark -r testdata/mmt.pcapng -Y mmt -T fields \
    -e mmt.type -e mmt.conn_id -e mmt.pkt_num
  tshark -2 -r testdata/mmt.pcapng -Y mmt
  ```
  Assert exact field values, accepted/rejected counts, absence of missing-decoder errors, and exit codes.
- [x] Pin Go and Wireshark major.minor pairs in the CI matrix (at least the primary Linux amd64 target). Add Linux arm64 when runners are available. Verify builds plus EPAN integration for every target, not just compilation.
- [x] Have CI verify plugin dynamic exports, dynamic dependencies without libzmq, and external consumer Go module builds without user-side C/CMake. Document target ABI checks and missing/incorrect dependency errors.
- [x] Document verified Arch/Debian/Fedora packages, locate installation paths using tshark -G folders, and explain binary compatibility, restart workflow, and debugging with nm/readelf/ldd/tshark stderr.
- [x] Create minimal, MMT, heuristic, nested, and external-consumer examples. README must cover go get + go build, include a conceptual diagram, link API docs, and explain known limitations.
- [x] Published [v0.1.0-beta.1](https://github.com/IamPierrot/wirebridge-go/releases/tag/v0.1.0-beta.1) from the reviewed `main` commit `6f599de0bdbe` after GCC and Clang CI passed. Verified an upgrade from `85ab39af2702` and loaded the resulting plugin in TShark. No binary artifacts published.

## 10. Extensions Beyond Wirego Parity (P3)

Start only after Gate D. Prioritize features needed by actual dissectors; do not delay v0.2.

- [x] Decode As registration and selectable dissector handles.
- [x] TCP desegmentation/reassembly: expose requested offset/length and consumed-length semantics using the correct native reassembly APIs. Test segmented PDUs, multiple PDUs per segment, retransmission, and out-of-order traffic. Do not replace the TCP stack.
- [x] Expert info (severity/group/message), generated fields, explicit typed values not directly present in the tvb, bitmasks, and value-string display. Validate field registration and offsets.
- [x] Child-dissector calls/dispatch through native tables and custom table registration. Queue C operations to apply after the runtime callback, prevent exceptions from crossing the Go stack, and define nested-call semantics.
- [x] Conversation and capture/frame state APIs, with state keys/lifetimes, redissection/idempotency, and cleanup. Do not retain tvbuff pointers.
- [x] Preferences (ports and other supported settings), idempotent handoff updates, and cache invalidation. Consider taps/postdissectors only if needed, in separate tasks.
- [x] Additional field types: IPv4/IPv6/MAC, float/double, time, bitfields, and other verified FT_* types. Expose only tested types.

## 11. Embedded Python Backend (P3, Separate Release)

- [ ] After the Go SDK, design a native .so that loads trusted user .py files directly, embedding CPython inside the Wireshark process instead of using a Python subprocess or ZMQ.
- [ ] Separate the reusable C core and runtime adapter function table/schema. The Go adapter must retain its existing Go-tool build workflow.
- [ ] Create a Python-only plugin build (C23 with CPython embedding headers/library, using python3-config --embed or pkg-config as appropriate). Building Python support must not require Go.
- [ ] Initialize the interpreter at the correct lifecycle stage using PyConfig/Py_InitializeFromConfig. Control the module search path; load only explicitly configured scripts from trusted sources. Never execute scripts from a capture or an arbitrary working directory.
- [ ] Implement a Python SDK with equivalent ProtocolSpec/FieldSpec/Packet/Result/Binding/heuristic/cache semantics. Map objects into C-owned descriptors/result batches; convert Python exceptions to diagnostics and manage reference counts, the GIL, and thread state.
- [ ] Reuse the C registry, packet snapshot, C-side validation, result tree, heuristic handling, and capture lifecycle. Do not duplicate the Wireshark plugin core.
- [ ] Document interpreter/ABI dependencies, extension-package import constraints, trusted scripts, and lifecycle/shutdown policy. Do not promise that Py_Finalize/reinitialization is safe without testing.
- [ ] Test the Python plugin using the same capture fixtures and parity expectations as Go. Ensure that building a Go SDK consumer does not require Python to be installed.
- [ ] Consider simultaneous cross-language usage only when integration-tested; prevent symbol collisions and duplicate protocol-filter registration.

**Gate F:** The Python plugin loads and dissects natively with equivalent Go parity features, without changing the one-command Go build.

## 12. Definition of Done

- [x] Go phases have reproducible commands, expected outputs, automated tests and documentation.
- [x] `tests/abi.sh` builds both Go-only consumers with `-buildmode=c-shared` and checks exported symbols and dynamic dependencies.
- [x] TShark loaded and dissected synthetic captures. An independent module fetched the SDK at `51093d54125d`; Wireshark 5.0.1 with `QT_QPA_PLATFORM=offscreen` invoked its UDP 9000 callback for the 13-byte MMT payload.
- [x] The Go parity matrix and multi-protocol dispatch are covered by `tests/integration`. See `docs/wirego-migration.md` for incompatibilities.
- [x] The C23 core and Go adapter run in process without ZMQ, a daemon or a Python dependency.
- [x] ABI compatibility, memory ownership, callback errors, trust and lifecycle limitations are documented in `docs/architecture.md`.
- [x] Generated binaries stay out of source control. [Hosted GCC and Clang verification](https://github.com/IamPierrot/wirebridge-go/actions/runs/51607383063) passed for the Go implementation on Linux amd64.
- [x] The README demonstrates building a plugin and checking exact field values.

## 13. References

See [the pinned source audit](docs/wirego-migration.md) for differences between the references and Wirego v2.1.0.

- https://github.com/quarkslab/wirego
- https://github.com/quarkslab/wirego/releases
- https://pkg.go.dev/github.com/quarkslab/wirego/wirego/wirego (older API version; reference only, not v2.1)
- https://github.com/quarkslab/wirego/blob/main/wirego_remote/go/examples/minimal/wirego_minimal.go
- https://github.com/quarkslab/wirego/blob/main/wirego_remote/go/examples/minimal/README.md
- https://github.com/quarkslab/wirego/blob/main/doc/PROTOCOL.md
- https://blog.quarkslab.com/getting-started-with-wirego.html
- https://github.com/wireshark/wireshark/tree/master/doc/plugins.example
- https://www.wireshark.org/docs/wsar_html/
- https://pkg.go.dev/cmd/cgo
- https://docs.python.org/3/extending/embedding.html
