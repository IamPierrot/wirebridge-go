# WireBridge

Build a native Wireshark EPAN plugin from Go. The SDK links C23 through CGO; plugin authors write Go only. The plugin runs inside Wireshark or TShark, with no listener, RPC or separate runtime service.

## Build prerequisites

The initial target is **Linux amd64, Wireshark 5.0**. Match the host's major.minor, development headers and libraries. Rebuild when the ABI changes. The baseline on Arch Linux uses Go 1.27.5, GCC 16.2.1, Clang 23.1.7, pkgconf 3.0.11 and Wireshark/TShark 5.0.1. Packages: `go`, `base-devel`, `pkgconf`, `wireshark-cli` (EPAN headers, libwireshark and libwsutil) and `lua` (provides `liblua.so.5.5` for Arch's libwireshark; no Lua source is needed). The compiler must accept `-std=gnu23`.

```sh
go version
go env CGO_ENABLED
cc --version
pkg-config --modversion wireshark
pkg-config --cflags --libs wireshark
tshark -v
```

If `pkg-config` cannot find `wireshark`, install matching development files and check `PKG_CONFIG_PATH`. A different TShark version on `PATH` can load different libraries. Check `ldd` on the plugin before loading it.

## Build and load

Start from [minimal](examples/minimal/main.go) or [MMT](examples/mmt/main.go). In your consumer module, install the [Go SDK beta](https://github.com/IamPierrot/wirebridge-go/releases/tag/v0.1.0-beta.1) and build from the directory containing `package main`:

```sh
go get github.com/IamPierrot/wirebridge-go@v0.1.0-beta.1
CGO_ENABLED=1 go build -buildmode=c-shared -o minimal.so .
```

If `wb.Register` or `wb.ProtocolSpec` is undefined, run `go list -m github.com/IamPierrot/wirebridge-go`. The initial revision `85ab39af2702` contained package documentation only. The command above upgrades it. If the output shows `=>`, check whether a `go.mod` or `go.work` replacement points at an old checkout. The [independent consumer](examples/external-consumer/go.mod) uses a local replacement for development only.

```text
Go init → Register → native EPAN plugin
Wireshark packet → C snapshot → Go parser → validated fields → Wireshark
```

From this repository, run the MMT example without touching your normal plugin directory:

```sh
go run ./tests/gen
work=$(mktemp -d)
(cd examples/mmt && CGO_ENABLED=1 go build -buildmode=c-shared -o "$work/mmt.so" .)
(
  export HOME="$work" XDG_CONFIG_HOME="$work/config" XDG_DATA_HOME="$work/data"
  dir=$(tshark -G folders | awk -F '\\t' '/^Personal Plugins:/ {print $2}')
  case "$dir" in "$work"/*) ;; *) exit 1 ;; esac
  mkdir -p "$dir/epan"
  cp "$work/mmt.so" "$dir/epan/"
  tshark -G plugins | grep mmt.so
  tshark -2 -r testdata/mmt.pcapng -Y mmt -T fields -e mmt.type -e mmt.conn_id -e mmt.pkt_num
)
```

Expect `0x2a`, `0x01020304`, `72623859790382856`. For normal use, place the `.so` under `epan/` in the matching **Personal Plugins** directory from `tshark -G folders`. Use an unprivileged account. Restart Wireshark after changes. Inspect `tshark -G protocols`, `tshark -G fields` and stderr if loading fails. Only install trusted plugins; Go runs in the host process and unloading is unsupported.

## Verification

```sh
go vet ./...
go test ./...
go test -race ./internal/model ./internal/registry ./internal/cache
sh tests/abi.sh
sh tests/native/run.sh
go test -tags=integration -count=1 ./tests/integration
```

`tests/abi.sh` checks the example and independent consumer with `nm -D`, `readelf -d` and `ldd`. Integration tests create synthetic captures and isolated profiles. The tested configuration is Linux amd64; other platforms and Wireshark ABI lines are not verified. No Python runtime is required.

Package names outside Arch (catalogs checked, builds not tested): [Debian](https://deb.debian.org/debian/pool/main/w/wireshark/) supplies `libwireshark-dev`, `libwsutil-dev` and `tshark`; Fedora supplies [wireshark-devel](https://packages.fedoraproject.org/pkgs/wireshark/wireshark-devel/) and [wireshark-cli](https://packages.fedoraproject.org/pkgs/wireshark/wireshark-cli/). Check the actual major.minor before using the SDK. A stable distribution may ship an older ABI.

See the [Go API](docs/api.md), [architecture](docs/architecture.md), [Wirego migration audit](docs/wirego-migration.md), [performance measurements](docs/performance.md) and [implementation gates](TASK.md).
