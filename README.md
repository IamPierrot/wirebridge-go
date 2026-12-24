# WireBridge

Build a native Wireshark EPAN plugin from Go. The SDK links C23 through CGO; plugin authors write Go only. The plugin runs inside Wireshark or TShark, with no listener, RPC or separate runtime service.

## Build prerequisites

The initial target is **Linux amd64, Wireshark 5.0**. Match the host's major.minor, development headers and libraries. Rebuild when the ABI changes. The baseline on Arch Linux uses Go 1.27.5, GCC 16.2.1, Clang 23.1.7, pkgconf 3.0.11 and Wireshark/TShark 5.0.1. Packages: `go`, `base-devel`, `pkgconf`, `wireshark-cli` (includes the EPAN headers, libwireshark and libwsutil). The compiler must accept `-std=gnu23`.

```sh
go version
go env CGO_ENABLED
cc --version
pkg-config --modversion wireshark
pkg-config --cflags --libs wireshark
tshark -v
```

If `pkg-config` cannot find `wireshark`, install matching development files and check `PKG_CONFIG_PATH`. A different TShark version on `PATH` can load different libraries. Check `ldd` on the plugin before loading it.

See the [architecture](docs/architecture.md), [Wirego migration audit](docs/wirego-migration.md) and [implementation gates](TASK.md).
