# Repository Guidelines

## 1. Project Overview

WireBridge lets Go authors build native Wireshark/TShark EPAN dissectors as shared libraries. Dissection runs inside the host process. No ZMQ, IPC, subprocesses or separate bridge.

The Go SDK builds a native plugin for Linux amd64 with Wireshark 5.0. Use `examples/mmt/` for UDP 9000 and `examples/external-consumer/` for a separate module. See `README.md` for isolated loading and verification.

## 2. Important Files

- Read [TASK.md](TASK.md) before changing code. Pick the smallest unblocked milestone. §3 is the original proposal; `docs/api.md` describes the current API. §§4–9 define acceptance gates.
- Keep [LICENSE](LICENSE) (MIT) intact. Pin Wirego v2.1.0 to a commit and compare its Go, Python and C sources against the references in `TASK.md` §13. Record differences, component licenses and attribution in `docs/wirego-migration.md`. Reproduce behavior independently, not the transport.
- `go.mod` sets the import path `github.com/IamPierrot/wirebridge-go`. The package name is `wirebridge` (`doc.go`). Preserve the path and its capitalization.
- Keep `README.md`, `docs/api.md`, examples and tests in sync with public changes. Document ownership in `docs/architecture.md`.

## 3. Runtime/Tooling Preferences

Target Linux ELF amd64 first. Use Go, CGO, GCC or Clang with C23 support, `pkg-config`, GLib, Wireshark development headers, libwireshark, libwsutil and TShark. CGO uses `#cgo pkg-config: wirebridge`. Build and install `libwirebridge` with CMake as described in `README.md`. Derive ABI versions from headers matching the host major.minor. Use public EPAN APIs; never hardcode paths or versions.

Prefer the Go standard library. Once the native dependency is installed, consumers write and build Go only. A future Python adapter must reuse the C core in a separate build.

## 4. Architecture & Data Flow

- **Go entry point:** Consumer `package main` calls `Register(ProtocolSpec)` in `init()` and leaves `main()` empty. Root `register.go` delegates to `internal/registry`; `native.go` blank-imports `internal/native`. Define public types in `internal/model` and alias them at the root. Internal packages never import the root.
- **Startup:** Deep-copy and validate specs in Go. Each protocol has a stable registration slot. C `plugin_register` hooks the lifecycle. During registration, freeze the registry and copy descriptors to C storage that outlives registration. Bind tables during handoff.
- **Packet path:** C snapshots the packet → Go receives a copy and invokes the protocol callback → C applies one validated, C-owned result batch. Keep parsing in user callbacks. Avoid per-field CGO calls. Heuristics may use a separate callback.

## 5. Key Directories

| Path | Responsibility |
| --- | --- |
| `internal/model/`, `internal/registry/`, `internal/cache/` | Pure Go types, validation and dispatch, optional bounded cache. Test without Wireshark headers. |
| `internal/native/` | Go bindings only. Include the installed `wirebridge/` headers; never copy C sources here. |
| `native/` | Git submodule of `wirebridge-native`. Change C in that repository first, then update the pin. `include/wirebridge/bridge.h` defines the ABI; `src/` implements EPAN integration. |
| `examples/minimal/`, `examples/external-consumer/` | In-module plugin and independent Go-only consumer with its own `go.mod`. |
| `tests/gen/`, `testdata/`, `tests/integration/`, `native/tests/` | Deterministic capture generator, fixtures, TShark assertions and native memory checks. |

## 6. Development Commands

Record the baseline before selecting the target:

```sh
go version
go env CGO_ENABLED
cc --version
pkg-config --modversion wireshark
tshark -v
```

From the module root:

```sh
go fmt ./...
go vet ./...
go test ./...
go test -race ./internal/model ./internal/cache ./internal/registry
sh tests/abi.sh
ctest --test-dir native/build --output-on-failure
sh native/tests/sanitize.sh
go test -tags=integration -count=1 ./tests/integration
```

From each example's `package main` directory, build and inspect the plugin. Use `c-shared`, never Go's `plugin` build mode.

```sh
CGO_ENABLED=1 go build -buildmode=c-shared -o demo.so .
nm -D --defined-only demo.so | grep plugin_
readelf -d demo.so
ldd demo.so
```

## 7. Code Conventions & Common Patterns

- Go: use `gofmt`, typed structs and callbacks. Wrap errors with context. Distinguish malformed input, callback failures and framework errors. Recover panics at every exported Go callback and return explicit status codes.
- C23: four spaces, `snake_case`, `static` helpers, `wb_` private symbols and fixed-width ABI types. Keep C types and pointers out of the Go API. Map protocol-local `FieldID` and enums explicitly to EPAN values.
- Keep EPAN calls on the host callback thread. Catch Wireshark exceptions entirely in C. Never retain Go pointers in C or pass packet-scoped objects to goroutines. Release batches on every exit path.
- Validate the entire batch in Go and C before changing columns or trees. Require nonnegative offsets and lengths, `offset <= caplen` and `length <= caplen - offset`. Bound payloads, strings, field counts, depth and result bytes. Never use reported length to authorize reads.
- Never hold locks across user callbacks. Expect repeated, out-of-order dissection. Keep caching off by default; reset on capture changes and never key by frame number alone. Restart the host to reload plugins.

## 8. Testing & QA

- Use Go's `testing` package. Add regression tests for bugs. Cover duplicate IDs, unknown tables, registry freeze, invalid fields, truncated and empty packets, nil trees, panics, redissection and capture reset. Fuzz pure-Go validation. Use sanitizers or Valgrind for native ownership checks.
- Verify `plugin_register`, `plugin_version`, `plugin_want_major`, `plugin_want_minor` and `plugin_describe` where supported. Check for unwanted dependencies such as `libzmq`. Never commit shared objects or generated headers.
- In an isolated temporary profile, use `tshark -G folders` to locate the personal EPAN plugin directory. Install there only, never with `sudo`. Check `tshark -G plugins`, `-G protocols` and `-G fields`. Run the capture commands in `TASK.md` §9, including `-2`. Assert exact values, acceptance counts and exit codes. Rejection must leave columns and trees untouched; accepted packets without fields must remain filterable.
- Mark tasks complete only with reproducible evidence. Compilation alone does not prove loading or dissection. If blocked, record the failing command, error and required environment in `TASK.md`. Claim support only for tested targets.
