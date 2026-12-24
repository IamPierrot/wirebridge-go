# Child dissectors

Return `Result.Calls` to dissect parts of the current packet. For example, a one-byte tag can select the dissector for the rest of the payload:

```go
func dissect(p wb.Packet) (wb.Result, error) {
    if len(p.Data) < 2 {
        return wb.Result{}, nil
    }
    return wb.Result{
        Accepted: true, Consumed: len(p.Data),
        Calls: []wb.ChildCall{{
            Binding: wb.Binding{Table: "envelope.tag", Uint: uint32(p.Data[0])},
            Offset: 1, Length: len(p.Data) - 1,
        }},
    }, nil
}
```

Choose exactly one target per call:

- `Handle: "data"` selects a registered dissector by name. For a WireBridge protocol, use its `Filter`.
- `Binding: wb.Binding{Table: "udp.port", Uint: 49006}` selects a numeric table entry. The default kind is `wb.BindingUint`. Native unsigned tables accept only values fitting their 8-, 16-, 24- or 32-bit selectors.
- `Binding: wb.Binding{Table: "media_type", Kind: wb.BindingString, String: "application/x-example"}` selects a string entry. The table controls case matching.

Choose names in trusted code, not from arbitrary packet text. Child calls pass no private dissector data. Use only dissectors and tables whose entries support that calling convention.

## Declaring a table

Add the declaration to the owning `wb.ProtocolSpec`:

```go
Tables: []wb.TableSpec{
    {Table: "envelope.tag", Name: "Envelope tag"},
    {Table: "envelope.format", Name: "Envelope format", Kind: wb.BindingString},
},
```

Add a normal `Bindings` entry to each child protocol, for example `{Table: "envelope.tag", Uint: 7}`. Register the owner and children in either order. WireBridge installs all tables before binding protocols. The owner does not need a binding in its own table. `Table` is the global identifier; `Name` is the display label. Use a protocol-specific prefix to avoid collisions. Custom tables accept `uint32` keys or case-sensitive, nonempty strings. A bundle can declare up to 32 tables. Duplicate declarations and conflicting binding kinds fail registration. If a declaration collides with a table already installed in EPAN, the bundle is not installed.

## Execution and failure behavior

- Only accepted results queue calls. Use a nonempty range entirely inside `Packet.Data`, relative to its start. Each child receives exactly that subset, starting at offset zero. Overlapping ranges are allowed. A callback can queue at most 32 calls.
- Go validates the result and copies the operations into the C-owned batch. After Go returns, C checks the batch and resolves all handles and table types before changing columns or the tree. An invalid range, unknown handle or table, or incompatible selector rejects the entire parent result. A missing table **entry**, disabled dissector or child rejection leaves the parent accepted and does not invoke a fallback.
- Calls run synchronously in order, depth first, after the parent fields and columns. Children share the native packet context and can update columns. They appear under the parent protocol when a tree exists and still run without one. A numeric match sets `Packet.Selector`; a string match sets `Packet.StringSelector`. The other selector can be inherited. Direct calls inherit both.
- A nested WireBridge callback receives its own Go snapshot. It cannot return a value to the original Go callback. The parent keeps its own `Consumed` length. Cached parent results replay the calls against the current native tables.
- Each outer call chain permits eight levels of queued children and 64 attempted calls across all branches in the plugin. Calls beyond a limit are skipped with a rate-limited diagnostic. An EPAN exception stops the throwing batch's remaining calls and is caught in C. The parent stays accepted; native changes already made are not rolled back. Batch memory is released on every return.

See `tests/integration/testdata/child/main.go` for a complete plugin using native handles, native tables and nested custom tables.
