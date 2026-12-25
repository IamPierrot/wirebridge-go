# Fields, computed values and expert info

`FieldSpec` registers filter names and their types. Each `ResultField` refers to one of those protocol-local IDs. Offsets are always relative to `Packet.Data`, including for children. Every highlighted range must fit in captured data, even when the value comes from Go. A zero-length range at the end is valid.

## Packet-backed fields

Leave `ResultField.Value` unset to decode bytes at `Offset` and `Length`. These types use Wireshark's native display filters:

| Type | Wire layout | Explicit value |
| --- | --- | --- |
| `FieldIPv4`, `FieldIPv6` | 4 or 16 network-order bytes | `IPv4Value([4]byte)`, `IPv6Value([16]byte)` |
| `FieldMAC` | 6 bytes | `MACValue([6]byte)` |
| `FieldFloat`, `FieldDouble` | 4 or 8 IEEE 754 bytes | `FloatValue(float32)`, `DoubleValue(float64)` |
| `FieldTime` | 4 or 8 bytes of Unix seconds, displayed in UTC | `TimeValue(time.Time)` preserves nanoseconds |
| `FieldBits` | 1–64 unsigned bits, most significant bit first | packet only |

Float, double and time use big-endian by default; set `EncodingLittleEndian` for little-endian wire data. Use the default encoding for addresses and bitfields. For `FieldBits`, `BitOffset` is 0–7 within the first byte, and `Length` must be exactly `(BitOffset + BitLength + 7) / 8`. For example, `{ID: 7, Offset: 3, Length: 2, BitOffset: 5, BitLength: 8}` reads the low three bits of byte 3 and high five bits of byte 4.

## Masks and labels

```go
wb.FieldSpec{
    ID: 1, Name: "Mode", Filter: "demo.mode", Type: wb.FieldUint16,
    Bitmask: 0x0f00, Values: map[uint64]string{0: "Idle", 9: "Busy"},
}
```

`Bitmask` applies to unsigned integers and one-byte booleans. It must fit the field. Zero disables masking. Wireshark masks unsigned values and shifts away the trailing zero bits, so `0x0907` yields `9` and displays `Busy (9)`. `Values` keys are the resulting filter values. Values that the mask cannot produce are rejected. `FieldBits` also accepts `Values`, but not a mask. A protocol may register up to 4096 labels in total. Labels must be nonblank UTF-8 without NULs, at most 4096 bytes each. Registration copies the maps.

## Explicit and generated fields

```go
wb.ResultField{ID: 1, Offset: 3, Length: 1, Value: wb.UintValue(0x0900)}
wb.ResultField{ID: 2, Generated: true, Value: wb.StringValue("derived")}
```

An explicit `Value` supplies the data independently of the highlighted bytes. `Generated` sets Wireshark's generated-item flag independently of `Value`. Use `BoolValue`, `UintValue` and `IntValue` for the corresponding types. Integers must fit their registered widths; supply the raw unsigned value **before** masking. Explicit zero and false are distinct from an unset value. `StringValue` works for `FieldString` and `FieldCString` and takes UTF-8 without a NUL terminator. `BytesValue` copies a byte slice, including any embedded zeros. Both are limited to 4096 bytes. `FieldNone` is a group and has no explicit value.

## Expert info

Register a `FieldExpert` with `Group` and `Severity`. Its name is the default message. It can appear anywhere in the result tree as a leaf and has its own display filter. It cannot be generated. Use `ExpertMessage` for a nonblank, packet-specific message, subject to the label text limits. Percent signs are literal.

```go
wb.FieldSpec{ID: 3, Name: "Unknown mode", Filter: "demo.bad_mode",
    Type: wb.FieldExpert, Group: wb.GroupProtocol, Severity: wb.SeverityWarning}
wb.ResultField{ID: 3, Offset: 3, Length: 1, Value: wb.ExpertMessage("Unknown mode 9")}
```

Filter with `demo.bad_mode` or inspect `_ws.expert.message`, `_ws.expert.group` and `_ws.expert.severity`. Severity choices are `SeverityComment`, `SeverityChat`, `SeverityNote`, `SeverityWarning` and `SeverityError`. Other groups include `GroupChecksum`, `GroupMalformed`, `GroupSequence` and `GroupSecurity`.

## Lifetime and checks

Field and expert registrations and label tables live in C storage for the plugin lifetime. Explicit values are immutable. The cache charges their data against its byte limit. Go checks the whole result before handing off a C-owned batch. C checks the ranges and typed values again before applying any tree or column changes. The batch is released after dissection, including on native exceptions.

Run `go test -run '^TestExtendedField' ./internal/model ./internal/cache ./internal/registry`, `sh native/tests/sanitize.sh` and `go test -tags=integration -count=1 -run '^TestExtendedFields$' ./tests/integration`. The integration plugin in `tests/integration/testdata/fields` exercises wire and computed values, label display, generated items and expert messages in an isolated TShark profile.
