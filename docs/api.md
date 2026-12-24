# Go dissector API

- [Preferences and configurable ports](prefs.md)

- [Conversation, capture and frame state](state.md)

- [Child calls and custom dissector tables](child.md)

- [Expert info, generated values, masks and additional field types](fields.md)

- [Decode As and TCP reassembly](tcp.md)

Import `wb "github.com/IamPierrot/wirebridge-go"` from `package main`. Call `wb.Register(wb.ProtocolSpec{…})` in `init`, check the error and leave `main` empty. See [minimal](../examples/minimal/main.go) for recognition without fields and [MMT](../examples/mmt/main.go) for a typed header.

## Registration

- Use distinct `Name`, `ShortName` and `Filter` across protocols. Filters start with a lowercase ASCII letter and contain lowercase letters, digits, `_`, `-` or nonrepeating internal dots. Protocol filters must be at least two characters and cannot be display-filter keywords. Use qualified field filters such as `mmt.type`. `FieldID` is local to the protocol.
- Slices are copied on registration. An optional `Setup func() error` runs once before host registration. A failed setup disables the bundle. Do not panic during `init`; the host cannot isolate it. A late registration returns an error.
- `Binding{Table: "udp.port", Kind: wb.BindingUint, Uint: 9000}` selects a table key, not a display-filter expression. Use `BindingString` with `String` for a string table such as `media_type`. Check the host with `tshark -G dissector-tables`. An unknown table, incompatible selector or missing heuristic parent disables all bindings for that protocol at handoff. Watch stderr for `wirebridge:` diagnostics.
- A `HeuristicBinding` needs a `Parent`, globally unique `Name` and `Match func(Packet) (bool, error)`. Set `Enabled: true` to enable by default. Only matches reach `Dissect`; a miss changes nothing. See [mixed detection](../examples/heuristic/main.go) and [two protocols](../examples/multi/main.go).

## Packet and result

`Packet.Data` is an owned copy of the current tvbuff. `CapturedLength` equals `len(Data)`; `ReportedLength` may be larger on a truncated capture. `Number` is the frame number. `Src` and `Dst` are numeric EPAN addresses; ports are meaningful only with `HasPorts`. Unavailable addresses are empty and missing ports are zero. `Layers` follows `packet_info.layers` in list order, mapping each available ID to its protocol filter name at callback entry. It can include the current dissector. `Selector` and `StringSelector` reflect the host's match fields. `BufferOffset` is the offset from the real buffer start or negative if unknown. `Visited` indicates redissection. Treat data and layers as read-only.

Return `wb.Result{}, nil` to decline. An accepted result requires `0 < Consumed <= len(Data)`. `Protocol` defaults to `ShortName`; an empty `Info` preserves the column. Acceptance creates a filterable protocol even with no fields. `ResultField.Offset` and `Length` refer to the supplied buffer, including nested `Children`; order and repeated IDs are preserved. Invalid batches, callback errors and recovered callback panics do not produce partial fields. The runtime limits diagnostics to eight per loaded library and does not log payloads.

| `FieldSpec.Type` | Required bytes | Display and encoding |
| --- | --- | --- |
| `FieldNone`, `FieldBytes` | Any captured range | Default; `FieldNone` groups children |
| `FieldBool` | 1 | No numeric display; zero is false |
| `FieldUint8/16/32/64` | 1/2/4/8 | Decimal by default or `DisplayHex`; big-endian by default or `EncodingLittleEndian` |
| `FieldInt8/16/32/64` | 1/2/4/8 | Decimal only; same endianness options |
| `FieldString` | Fixed length | UTF-8 by default or `EncodingASCII` |
| `FieldCString` | Includes the first NUL as the last byte | Same as `FieldString` |

[The nested example](../examples/nested/main.go) exercises these mappings. Limits: 64 protocols and 16 heuristic routes per bundle, 4096 fields and bindings per spec, 16 MiB per packet, 256 layers, 4096 result items, 32 levels and 4096 bytes per descriptor or column string. Check ranges before accessing bytes in your parser.

## Cache and lifecycle

Leave `CachePolicy` zero for stateful dissectors. Only enable it for deterministic, side-effect-free callbacks: set `Enabled` and positive `MaxEntries` and `MaxBytes`. The byte budget covers copied data, strings, field nodes and entry/list storage, not allocator or map overhead. Hits skip the callback. Concurrent misses may both run. Heuristic paths, empty data, unknown offsets and unnumbered packets bypass the cache.

Each protocol has a separate LRU. A matching hash also requires equal packet metadata, pass, selector, buffer offset, layers and full payload bytes. Capture init and cleanup replace the cache generation. Never rely on callback order, goroutine identity or exactly-once execution. See [ownership and safety](architecture.md).
