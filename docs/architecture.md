# Native runtime contract

```text
Go init → Register → Go registry
EPAN registration → freeze + setup → C descriptors → handoff
packet → C snapshot → Go callback → C batch → EPAN tree and columns
```

`internal/native` is the only CGO package. It uses `pkg-config` to link the installed `libwirebridge.so.1`. The `native` submodule pins the C source; Go module downloads use the installed headers, not a checkout-relative path.

The plugin exports Wireshark's entry points through `wirebridge/go_adapter.h`, which includes `_cgo_export.h`. `plugin_register` attaches a `wb_runtime` callback table, not `main`. The library keeps each plugin's protocol indexes, heuristic routes and callbacks separate. The loader checks `plugin_want_major` and `plugin_want_minor` from the build headers. `plugin_version` and `WB_ABI_VERSION` are independent of those numbers.

| Data | Owner and lifetime | Release |
| --- | --- | --- |
| Registered specs, callbacks and validation indexes | Go, frozen at startup | Go GC; process lifetime |
| Names, descriptors, `hf` and subtree slots, callback contexts | C storage, stable while EPAN can refer to them | Process lifetime, never at capture reset |
| tvbuff, packet info, layer list, tree | Borrowed from EPAN for this call only | Host; address text uses the packet pool |
| Payload and metadata visible to Go | Go copies, read-only to callbacks | Go GC |
| Result fields, explicit values, column text and child calls | C allocations, filled by Go after validation | `wb_release` uses `free` on every exit, including exceptions |
| Cached results | Bounded Go-owned copies, disabled by default | Eviction or capture/configuration reset |
| Stateful history | Go-owned versions and input identities, separate per protocol | Capture or configuration reset |
| Preferences | EPAN owns current string settings; Go publishes immutable copies | Old snapshots expire when in-flight readers finish |

No Go pointer is retained by C. The calling host thread snapshots input before Go runs. Native code validates the returned batch again before updating EPAN. Field offsets are relative to the supplied tvbuff and bounded by captured bytes, not reported length. The batch stores preorder slots and depths; it cannot encode a cycle. EPAN exceptions stay in C. An exported callback panic becomes a failure status, not a partially accepted result.

Plugins are trusted native code. An `init` panic, native crash, data race or runaway parser can take down the host. Do not call EPAN from a goroutine. Restart the application after replacing a plugin; Go runtime unloading is unsupported.
