# Stateful dissectors

Set `ProtocolSpec.Stateful: true` to get `Packet.State` during `Dissect`.
The callback signature is unchanged. The result cache is bypassed even when a
valid `CachePolicy` is enabled. Ordinary protocols and heuristic `Match`
predicates receive nil state. `Match` must not change parser state.

For example, number the accepted messages in each conversation. `wb` denotes
`github.com/IamPierrot/wirebridge-go`.

```go
func dissect(p wb.Packet) (wb.Result, error) {
    if len(p.Data) == 0 {
        return wb.Result{}, nil
    }
    previous, _ := p.State.Get(wb.ConversationScope, "sequence")
    n, _ := strconv.Atoi(previous) // missing on the first message
    sequence := strconv.Itoa(n + 1)
    if err := p.State.Set(wb.ConversationScope, "sequence", sequence); err != nil {
        return wb.Result{}, err
    }
    return wb.Result{Accepted: true, Consumed: len(p.Data), Info: sequence}, nil
}
```

## Namespaces and lifetime

Every namespace is private to the registered protocol and the current capture
analysis. `Get(scope, key)` returns `(value, found)`. `Set(scope, key, value)`
and `Delete(scope, key)` stage changes visible to subsequent reads in the call.
Check their errors. Keys and values are immutable Go strings (binary is fine);
an empty value is distinct from a missing key.

| `StateScope` | Shared by |
| --- | --- |
| `CaptureScope` | All calls for the protocol in this analysis |
| `ConversationScope` | Both directions of the same Wireshark conversation |
| `FrameScope` | All inputs for `Packet.Number`, including different sub-buffers |

Before entering Go for a stateful protocol, the bridge finds or creates the EPAN
conversation, including on heuristic candidates. `Packet.ConversationID` is its
capture-local index (zero is valid), not a port pair or a pointer.
`Packet.ProtocolLayer` is Wireshark's occurrence number for the protocol in the
frame. Neither field is populated for ordinary protocols. A frame number of zero
cannot identify state and is rejected. Do not retain `State` or use it from
another goroutine. Capture initialization and cleanup discard all namespaces
and replay history together. In-flight callbacks finish against the old state.

## Redissection and concurrency

A validated, accepted Go result commits the staged changes atomically, before
native result application. Rejection, callback error, panic, invalid Go results
and TCP requests without a complete prefix commit nothing. Changing a protocol
preference starts a fresh state history; repeating the same handoff does not.
A later native application failure does not undo a successful Go commit.

The first accepted observation determines the order, even if frames arrive out
of order or `Packet.Visited` is already true. For each input, `State.Replay()`
reports whether a previous call committed. Identity combines frame number,
conversation index, protocol occurrence, buffer offset, reported length, numeric
and string selectors, and the SHA-256 digest of the captured bytes. This also
handles unknown offsets. Equal inputs with these same identifiers count once;
multiple messages parsed in one callback need their own application keys.

On replay, `Dissect` runs again. `Get` starts from the original **pre-call**
values in all three scopes. Writes still read back locally but are discarded, so
the example produces the same sequence on repeated and two-pass dissection.
To recover an annotation written by that call, `State.SavedFrame(key)` reads
`FrameScope` immediately **after** the original commit, excluding later changes.
It returns `("", false)` if missing or on the first call.

Callbacks run without state locks. If another call commits first, a competing
writer can run again with an updated snapshot. After 64 conflicting attempts
the dispatch fails without committing. Keep callbacks deterministic and free
of external side effects: neither `!Visited` nor `!Replay()` is an exactly-once
signal for I/O.

Keys must contain 1–4096 bytes; values may contain 0–4096 bytes. A call may
write up to 4096 distinct scoped keys. Each protocol has a 64 MiB logical
history budget per analysis: 128 bytes plus the string selector per accepted
input, and 128 bytes plus key and value lengths per committed change (including
deletes). This is not a process memory limit. New commits that exceed the
budget fail atomically. Existing inputs can still replay; no old state is
evicted and accidentally counted again. The bridge retains neither packet
buffers nor EPAN pointers in this history.
