# Decode As and TCP reassembly

To offer a protocol without taking over a port, use this entry in `ProtocolSpec.Bindings`:

```go
[]wb.Binding{{Table: "tcp.port", Kind: wb.BindingDecodeAs}}
```

Leave `Uint` and `String` unset. The table must exist and support Decode As. WireBridge checks every binding before installing any for that protocol. Multiple protocols may offer different handles on the same table. Select the protocol by its `ShortName` in Wireshark's Decode As dialog or by its `Filter` in TShark. For example, with the [test plugin](../tests/integration/testdata/tcp/main.go) loaded:

```sh
tshark -r capture.pcap -d tcp.port==49010,wbtcp -T fields -e wbtcp.message
```

A normal `BindingUint` or `BindingString` sets a default selector and EPAN already offers that handle on tables supporting Decode As. You need no extra entry there.

## Parsing a TCP buffer

`Packet.Data` may contain a fragment, a reassembled PDU, several complete PDUs, or complete PDUs followed by a fragment. Parse from the beginning of **this buffer** each time. TCP owns sequence numbers, retransmissions, out-of-order delivery and the saved bytes. Do not accumulate segments in Go.

If an incomplete PDU starts at `offset` and its total size is known, request the missing bytes after parsing any complete PDUs:

```go
if p.CanDesegment {
    r.Accepted = true
    r.Consumed = len(p.Data)
    r.DesegmentOffset = offset
    r.DesegmentLength = size - (len(p.Data) - offset)
    return r, nil
}
```

- `DesegmentOffset` is the first byte of the incomplete PDU, in `[0, len(p.Data))`. `DesegmentLength` is the **additional** byte count, not the total size. If the header is incomplete, use `wb.DesegmentOneMoreSegment` until the size is known. A known reassembled PDU must fit the 16 MiB payload limit.
- `Consumed` is the positive byte count returned to EPAN. On a request it must equal the full buffer length, even when the first PDU is incomplete. With offset zero, supply no fields: the bridge leaves the tree and columns alone. With a nonzero offset, only the complete prefix is displayed and all field ranges must fit it. TCP can present the unfinished PDU again starting at byte zero.
- `CanDesegment` is false when TCP does not offer reassembly or the capture is truncated. Leave both request fields zero. Return only the complete prefix with `Consumed` set to its size, or reject with `wb.Result{}` when no complete PDU is available. Rejection makes no request. When all PDUs are complete, consume the parsed bytes and leave both request fields zero.

The bridge applies validated requests to EPAN's `packet_info` after the callback returns. Whether more data arrives depends on the capture and TCP preferences. The [TShark tests](../tests/integration/tcp_test.go) enable `tcp.desegment_tcp_streams` and `tcp.reassemble_out_of_order` and check both single-pass and `-2` output:

```sh
go test -tags=integration -count=1 -run '^TestTCP$' ./tests/integration
```
