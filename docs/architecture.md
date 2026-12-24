# Native runtime contract

```text
Go init → Register → Go registry
EPAN registration → freeze + setup → C descriptors → handoff
packet → C snapshot → Go callback → C batch → EPAN tree and columns
```

`internal/native` is the only CGO package. `plugin_register` attaches EPAN callbacks; it never calls `main` or manipulates Go startup. Only `go_adapter.c` includes `_cgo_export.h`. The loader checks `plugin_want_major` and `plugin_want_minor` from the build headers. The SDK's `plugin_version` and private `WB_ABI_VERSION` are independent of those numbers.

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
