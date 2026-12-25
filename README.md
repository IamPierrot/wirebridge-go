# WireBridge

WireBridge lets you write native [Wireshark](https://www.wireshark.org/) dissectors in Go and build them as shared libraries (`.so`) using CGO.

> **Beta:** [v0.1.0-beta.1](https://github.com/IamPierrot/wirebridge-go/releases/tag/v0.1.0-beta.1). Tested on Linux amd64 with Wireshark 5.0. The API may change.

## Requirements

- Go 1.27.5+
- C23 compiler, `pkg-config` and CMake 3.21+ to build the native library
- Wireshark/TShark and matching development libraries

On Arch Linux:

```sh
sudo pacman -S --needed go base-devel pkgconf cmake wireshark-cli lua
```

On Debian, install `libwireshark-dev`, `libwsutil-dev` and `tshark`. On Fedora, install `wireshark-devel` and `wireshark-cli`. These distributions have not been tested.

The Wireshark major and minor versions used to build and load the plugin must match.

## Getting Started

### Install the native library from source

The development branch uses [wirebridge-native](https://github.com/IamPierrot/wirebridge-native). The published `v0.1.0-beta.1` still bundles its C sources and skips this step.

```sh
git clone --recurse-submodules https://github.com/IamPierrot/wirebridge-go.git
cd wirebridge-go
# For an existing checkout: git submodule update --init native
cmake -S native -B native/build -DCMAKE_INSTALL_PREFIX="$HOME/.local" -DCMAKE_INSTALL_LIBDIR=lib
cmake --build native/build
cmake --install native/build
export PKG_CONFIG_PATH="$HOME/.local/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
export LD_LIBRARY_PATH="$HOME/.local/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
pkg-config --modversion wirebridge
cd ..
```

`go get` doesn't fetch submodules. Install the library once per machine. Keep `PKG_CONFIG_PATH` set when building and `LD_LIBRARY_PATH` set when starting Wireshark or TShark unless you installed to system search paths. Only the plugin belongs in `epan/`. Rebuild both after changing Wireshark major or minor versions.

### 1. Create a project

```sh
mkdir demo && cd demo
go mod init example.com/demo
go get github.com/IamPierrot/wirebridge-go@main
```

### 2. Write a dissector

Create `main.go`. This example recognizes UDP packets on port 9000 starting with `WB` and exposes a message type and sequence number.

```go
package main

import (
	"log"

	wb "github.com/IamPierrot/wirebridge-go"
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
			{ID: 1, Name: "Type", Filter: "wbdemo.type",
				Type: wb.FieldUint8, Display: wb.DisplayHex},
			{ID: 2, Name: "Sequence", Filter: "wbdemo.seq",
				Type: wb.FieldUint16, Encoding: wb.EncodingBigEndian},
		},
		Dissect: dissect,
	})
	if err != nil {
		log.Printf("registration: %v", err)
	}
}

func dissect(p wb.Packet) (wb.Result, error) {
	if len(p.Data) < 5 || p.Data[0] != 'W' || p.Data[1] != 'B' {
		return wb.Result{}, nil
	}

	return wb.Result{
		Accepted: true,
		Consumed: len(p.Data),
		Fields: []wb.ResultField{
			{ID: 1, Offset: 2, Length: 1},
			{ID: 2, Offset: 3, Length: 2},
		},
	}, nil
}

func main() {}
```

### 3. Build and install

```sh
CGO_ENABLED=1 go build -buildmode=c-shared -o demo.so .
tshark -G folders
```

Copy `demo.so` into the `epan/` subdirectory of the **Personal Plugins** directory shown by TShark. Create the subdirectory if needed.

Restart Wireshark and verify:

```sh
tshark -G plugins | grep demo.so
```

### 4. Test

```sh
printf '000000  57 42 2a 00 07\n' | text2pcap -q -u 51000,9000 - demo.pcapng
tshark -r demo.pcapng -Y wbdemo -T fields -e wbdemo.type -e wbdemo.seq
```

Expected output:

```text
0x2a	7
```

Open the capture in Wireshark and try the display filter `wbdemo.seq == 7`.

## Features

- Native Wireshark and TShark plugins
- Protocol registration and dissector table bindings
- Typed fields, nested fields and heuristic detection
- TCP reassembly and Decode As
- Expert info, child dissectors, preferences and state
- Multiple protocols in a single plugin

## Documentation

- [Go API](docs/api.md)
- [Field types](docs/fields.md)
- [TCP reassembly](docs/tcp.md)
- [Child dissectors](docs/child.md)
- [State](docs/state.md) and [preferences](docs/prefs.md)
- [Examples](examples/)
- [Architecture](docs/architecture.md)

## Contributing

Bug reports and pull requests are welcome. See [GitHub Issues](https://github.com/IamPierrot/wirebridge-go/issues).

## Acknowledgments

Inspired by [Wirego](https://github.com/quarkslab/wirego)
by Quarkslab (thanks sir). Unlike Wirego, WireBridge runs Go dissectors
directly inside Wireshark through CGO.

## License

[MIT](LICENSE). Compiled plugins are also subject to the license terms of the Wireshark libraries they link against.
