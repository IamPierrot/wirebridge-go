# WireBridge (wirebridge-go)

## Description

WireBridge is a Go library for writing [Wireshark](https://www.wireshark.org/) dissectors. A dissector tells Wireshark how to recognize a protocol, which bytes belong to each field and how to display them.

You write the parser in Go and build a native `.so` with `go build`. Wireshark and TShark load the same plugin. You can filter on your fields in Wireshark or extract them from a capture with TShark.

> **Beta: [v0.1.0-beta.1](https://github.com/IamPierrot/wirebridge-go/releases/tag/v0.1.0-beta.1)**
>
> The API may change before the first stable release. We've tested Linux amd64 with Wireshark 5.0. Please report bugs through [GitHub Issues](https://github.com/IamPierrot/wirebridge-go/issues).

## Concept

I'm more familiar with Go than C or Lua. I wanted to use the same Go parser in Wireshark that I'd use in a command-line tool, so I wrote a bridge between Wireshark and Go.

WireBridge uses CGO to connect your Go code to a C23 runtime that calls Wireshark's native dissection API (EPAN). Your Go function receives the packet and returns the fields it recognized. The bridge adds those fields to Wireshark's packet details. Everything runs inside Wireshark or TShark, with no separate listener, RPC service or Python runtime.

```text
Go init → Register → native EPAN plugin
Wireshark packet → C snapshot → Go parser → validated fields → Wireshark
```

## Getting started

### Requirements

The tested target is **Linux amd64 with Wireshark 5.0**. Install Go 1.27.5 or later, a C compiler that accepts `-std=gnu23`, `pkg-config`, TShark and the Wireshark development headers and libraries. Install the Wireshark desktop application if you want to inspect packets in the GUI.

On Arch Linux, install these packages with your package manager:

```sh
pacman -S --needed go base-devel pkgconf wireshark-cli lua
```

`wireshark-cli` supplies the EPAN headers, libwireshark and libwsutil. Arch's libwireshark also needs `liblua.so.5.5` from `lua`. You don't need to write Lua. We tested Go 1.27.5, GCC 16.2.1, Clang 23.1.7, pkgconf 3.0.11 and Wireshark/TShark 5.0.1.

On [Debian](https://deb.debian.org/debian/pool/main/w/wireshark/), look for `libwireshark-dev`, `libwsutil-dev` and `tshark`. Fedora packages the headers in [wireshark-devel](https://packages.fedoraproject.org/pkgs/wireshark/wireshark-devel/) and the CLI in [wireshark-cli](https://packages.fedoraproject.org/pkgs/wireshark/wireshark-cli/). We checked the package names but haven't tested builds on those distributions.

```sh
go version
go env CGO_ENABLED
cc --version
pkg-config --modversion wireshark
pkg-config --cflags --libs wireshark
tshark -v
```

Compare the version from `pkg-config` with the first line of `tshark -v`. The major and minor numbers must match the Wireshark installation that will load the plugin. Rebuild when either number changes. Other platforms and Wireshark ABI versions are unverified.

### Installing the library

If you already have a Go module, run:

```sh
go get github.com/IamPierrot/wirebridge-go@v0.1.0-beta.1
```

Import the package as `wb "github.com/IamPierrot/wirebridge-go"`. If you're starting from scratch, follow [How to use](#how-to-use) below. You don't need to clone the repository.

### Build from source

To try a working plugin before writing your own, clone the repository and build the [MMT example](examples/mmt/main.go):

```sh
git clone https://github.com/IamPierrot/wirebridge-go.git
cd wirebridge-go
CGO_ENABLED=1 go build -buildmode=c-shared -o mmt.so ./examples/mmt
```

The [MMT walkthrough](#try-the-mmt-example) generates a sample capture and loads the plugin in a temporary directory. Both MMT and the tutorial below use UDP port 9000, so install only one of them in your personal plugin directory.

## How to use

### 1. Create a Go module

The following steps build a UDP plugin and generate a test capture. Start in a new directory outside the WireBridge checkout. If you already have a module, create a directory for your `package main` and skip `go mod init`.

```sh
mkdir minimal && cd minimal
go mod init example.com/minimal
```

### 2. Write the dissector

The example protocol uses UDP port 9000. Each message starts with the ASCII letters `WB`, followed by a one-byte message type and a two-byte sequence number in network byte order. For example, `57 42 2a 00 07` means type `0x2a`, sequence `7`.

Save this as `main.go`:

```go
package main

import (
	"fmt"
	"log"

	wb "github.com/IamPierrot/wirebridge-go"
)

const (
	messageType wb.FieldID = 1
	sequence    wb.FieldID = 2
)

func init() {
	err := wb.Register(wb.ProtocolSpec{
		Name:      "WireBridge Demo",
		ShortName: "WBDEMO",
		Filter:    "wbdemo",
		Bindings: []wb.Binding{
			{Table: "udp.port", Kind: wb.BindingUint, Uint: 9000},
		},
		Fields: []wb.FieldSpec{
			{ID: messageType, Name: "Message type", Filter: "wbdemo.type",
				Type: wb.FieldUint8, Display: wb.DisplayHex},
			{ID: sequence, Name: "Sequence", Filter: "wbdemo.seq",
				Type: wb.FieldUint16, Encoding: wb.EncodingBigEndian},
		},
		Dissect: dissect,
	})
	if err != nil {
		log.Printf("wbdemo registration: %v", err)
	}
}

func dissect(p wb.Packet) (wb.Result, error) {
	if len(p.Data) < 5 || p.Data[0] != 'W' || p.Data[1] != 'B' {
		return wb.Result{}, nil
	}
	return wb.Result{
		Accepted: true,
		Consumed: len(p.Data),
		Info:     fmt.Sprintf("Message type 0x%02x", p.Data[2]),
		Fields: []wb.ResultField{
			{ID: messageType, Offset: 2, Length: 1},
			{ID: sequence, Offset: 3, Length: 2},
		},
	}, nil
}

func main() {}
```

#### How the API works

1. **Register once.** `wb.Register` records a `wb.ProtocolSpec` during `init()`. Wireshark calls the plugin through its native entry points, so `main()` stays empty. Log registration errors instead of panicking inside the host.
2. **Choose traffic.** `wb.Binding` selects an entry in a dissector table. Use `udp.port` and the number `9000` here. The expression `udp.port == 9000` belongs in Wireshark's display filter bar.
3. **Describe the fields.** Each `wb.FieldSpec` gives a field a protocol-local ID, a filter name and a type. Use the same ID in `wb.ResultField` to tell Wireshark where to read the value. Here, `wbdemo.seq` starts at byte 3 of the UDP payload, not byte 3 of the Ethernet frame.
4. **Check the payload.** `wb.Packet.Data` is a Go-owned copy. Treat it as read-only and check `len(p.Data)` before indexing. A truncated packet can have a larger `ReportedLength`. Returning `wb.Result{}, nil` declines the packet without changing its columns or tree.
5. **Return the dissection.** Set `Accepted` and the number of bytes `Consumed`. Wireshark reads the fields from the supplied ranges. `ShortName` sets the Protocol column unless you override `Result.Protocol`. An empty `Info` leaves the Info column alone.

### 3. Build the plugin

Run these commands in the directory containing `main.go`:

```sh
go get github.com/IamPierrot/wirebridge-go@v0.1.0-beta.1
CGO_ENABLED=1 go build -buildmode=c-shared -o minimal.so .
```

Use `-buildmode=c-shared`, not Go's `-buildmode=plugin`. The file to install is `minimal.so`. Its filename can differ from the protocol filter `wbdemo`.

### 4. Install the plugin in Wireshark

Only install plugins you trust. They run inside the host process. Close Wireshark before replacing a loaded `.so`, then run the following as your normal user:

```sh
tshark -G folders
```

Find **Personal Plugins**, not **Personal Lua Plugins**. Put `minimal.so` in the `epan` subdirectory of that versioned path. On Linux, these commands read the path from TShark and install the file:

```sh
(
  set -e
  dir=$(tshark -G folders | awk -F '\t' '/^Personal Plugins:/ {print $2}')
  case "$dir" in /*) ;; *) echo 'Personal Plugins directory not found' >&2; exit 1 ;; esac
  mkdir -p "$dir/epan"
  install -m 755 minimal.so "$dir/epan/minimal.so"
)
tshark -G plugins | grep -F minimal.so
tshark -G protocols | grep -w wbdemo
tshark -G fields | grep -F 'wbdemo.'
```

The first check lists the shared library. The next two should show `WireBridge Demo`, `wbdemo.type` and `wbdemo.seq`. Restart Wireshark after every rebuild and reinstall. The Go runtime doesn't support unloading the plugin in place.

### 5. Decode a test packet

Use Wireshark's `text2pcap` tool to wrap the five example bytes in a UDP datagram from port 51000 to port 9000:

```sh
printf '000000  57 42 2a 00 07\n' | text2pcap -q -u 51000,9000 - demo.pcapng
tshark -n -r demo.pcapng -Y 'wbdemo.type == 0x2a' -T fields \
  -e _ws.col.Protocol -e wbdemo.type -e wbdemo.seq
```

Expected output, separated by tabs:

```text
WBDEMO	0x2a	7
```

In Wireshark, open `demo.pcapng`, enter `wbdemo.seq == 7` in the display filter bar and expand **WireBridge Demo** in the packet details. Select **Sequence** to highlight `00 07` in the packet bytes.

To check rejection, change the first byte from `57` to `58` and generate the capture again. `udp.port == 9000` will still match, but `wbdemo` won't.

### 6. API reference and examples

| What you need | API and example |
| --- | --- |
| Recognize a packet without adding fields | Return an accepted `wb.Result` with a positive `Consumed` length. See [minimal](examples/minimal/main.go). |
| Decode a binary header | Set widths, byte order and display formats in `wb.FieldSpec`. See [MMT](examples/mmt/main.go). |
| Group or repeat fields | Use `wb.ResultField.Children`. Child offsets still refer to `p.Data`. See [nested fields](examples/nested/main.go). |
| Detect traffic without a fixed port | Set `wb.HeuristicBinding.Match` and choose a parent such as `udp`. See [heuristic detection](examples/heuristic/main.go). |
| Register several protocols in one `.so` | Call `wb.Register` for each protocol. See [multiple protocols](examples/multi/main.go). |
| Handle split TCP messages or offer Decode As | Use [TCP reassembly and Decode As](docs/tcp.md). |
| Add computed values, bitfields or warnings | See [field types and expert info](docs/fields.md). |
| Hand part of a packet to another dissector | Queue [child calls](docs/child.md) on the result. |
| Track a conversation or expose configurable ports | Use [state](docs/state.md) or [preferences](docs/prefs.md). |

Wireshark may dissect the same frame more than once or visit frames out of order. Don't use a global packet counter to track a conversation. The [Go API guide](docs/api.md) covers packet metadata, validation limits and when to enable the optional cache.

### 7. Common workflows

#### Try the MMT example

From the repository root, try the MMT example in a temporary profile without changing your normal plugin directory:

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

Expect `0x2a`, `0x01020304`, `72623859790382856`.

#### Test a local SDK change

The [independent consumer](examples/external-consumer/go.mod) uses a `replace` directive to point at the local SDK. From the repository root, run:

```sh
(cd examples/external-consumer && CGO_ENABLED=1 go build -buildmode=c-shared -o external.so .)
```

#### Troubleshooting

- **`wb.Register` or `wb.ProtocolSpec` is undefined.** Run `go list -m github.com/IamPierrot/wirebridge-go`. The initial revision `85ab39af2702` contained package documentation only. Repeat step 3 to upgrade. If the output shows `=>`, check whether a `go.mod` or `go.work` replacement points at an old checkout.
- **`pkg-config` can't find `wireshark`.** Install the matching development files and check `PKG_CONFIG_PATH`. A different TShark version on `PATH` may load different libraries. Run `ldd minimal.so` and look for `not found`.
- **The plugin loads but the filter is missing.** Check TShark's stderr for `wirebridge:` diagnostics. Protocol names and filters must be unique. Remove older copies of the same plugin from the personal `epan/` directory and restart Wireshark.
- **The filter exists but matches nothing.** Check `udp.port == 9000` first. Then inspect the payload length and the `WB` prefix. The example deliberately declines other traffic on the same port.

## Contributing

### Bug reports

Open an [issue](https://github.com/IamPierrot/wirebridge-go/issues) with your OS and architecture, Go and Wireshark versions, WireBridge version, steps to reproduce the bug and any errors from the build or TShark. If the problem depends on a packet, include a synthetic capture or a hex dump with sensitive data removed.

### Feature requests

Describe the protocol you're working with, what you want Wireshark to display and where the current API falls short. A small packet example and the fields you expect are especially useful.

### Pull requests

Create a branch for your change. Keep the patch focused, format Go code with `gofmt` and add a regression test for bug fixes. From the repository root, run:

```sh
go vet ./...
go test ./...
go test -race ./internal/model ./internal/registry ./internal/cache
sh tests/abi.sh
sh tests/native/run.sh
go test -tags=integration -count=1 ./tests/integration
```

`tests/abi.sh` checks the example and independent consumer with `nm -D`, `readelf -d` and `ldd`. Integration tests create synthetic captures and isolated profiles.

Include the checks you ran in your pull request. See the [architecture](docs/architecture.md), [Wirego migration guide](docs/wirego-migration.md), [performance measurements](docs/performance.md) and [implementation gates](TASK.md).

## License

WireBridge is [MIT licensed](LICENSE). If you distribute a compiled plugin, check the license terms for the Wireshark libraries it links against.
