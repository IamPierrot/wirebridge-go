# Protocol preferences

Declare preferences in `ProtocolSpec.Preferences`. Wireshark displays them in the protocol's preferences pane; TShark accepts `-o <filter>.<name>:<value>`. Use a port preference **instead of** a fixed `Binding` for that port.

```go
spec.Preferences = []wirebridge.PreferenceSpec{
    {Name: "port", Title: "UDP port", Kind: wirebridge.PreferencePort, Table: "udp.port", Uint: 49003},
    {Name: "detect", Title: "Detect marker", Kind: wirebridge.PreferenceBool},
    {Name: "limit", Title: "Limit", Kind: wirebridge.PreferenceUint, Uint: 7},
    {Name: "label", Title: "Label", Kind: wirebridge.PreferenceString, String: "default"},
}
```

Use `p.Preferences.Bool("detect")`, `p.Preferences.Uint("port")`, `p.Preferences.Uint("limit")` and `p.Preferences.String("label")` in `Dissect` or a heuristic `Match` callback. The snapshot is immutable and Go-owned. Lookups with an unknown name or the wrong type return the Go zero value. `Setup` runs before preferences are applied.

- Declare at most 64 preferences per protocol. Use unique local names starting with a lowercase letter, then lowercase letters, digits, underscores or dots. No empty dot segments or protocol prefix. `Title` is required; `Description` is optional. Text must be valid UTF-8 with no NUL, at most 4096 bytes.
- Set only the default field for the chosen kind. Booleans use `Bool`, decimal unsigned 32-bit values use `Uint`, and text uses `String`.
- A port binds one `udp.port`, `tcp.port` or `sctp.port` selector from 1 to 65535. Zero disables that binding. Use separate preferences for multiple ports. Fixed bindings and heuristics remain registered. Duplicate defaults conflict with other declared bindings, including those of another protocol in the same plugin.
- Choose a free port. An invalid setting or occupied destination rejects the protocol's update as a unit, with a diagnostic; it does not steal a binding. If a default is occupied at startup, the plugin does not install its configurable bindings until the conflict is resolved. Reapplying unchanged preferences does not re-register handles, rebind ports or invalidate the cache. A change replaces the affected protocol's cache and snapshot together. A capture reset clears the cache, not the preferences.

For the [test plugin](../tests/integration/testdata/prefs/main.go), the following selects UDP 49004 in place of 49003 and changes the callback settings:

```sh
tshark -r capture.pcapng -o wbprefs.port:49004 -o wbprefs.detect:TRUE \
  -o wbprefs.limit:42 -o wbprefs.label:custom -Y wbprefs -T fields -e frame.number -e _ws.col.info
```
