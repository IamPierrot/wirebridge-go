# WireBridge

WireBridge lets you write native [Wireshark](https://www.wireshark.org/) dissectors in Go and build them as shared libraries (`.so`) using CGO.

[WireBridge Go v1.0.1](https://github.com/IamPierrot/wirebridge-go/releases/tag/v1.0.1) was tested on Linux amd64 with Wireshark 5.0.

## Requirements

- Go 1.27.5+
- C23 compiler and `pkg-config`
- Wireshark/TShark and matching development libraries
- `libwirebridge.so.1` and its headers

The Wireshark major and minor versions used to build and load the plugin must match.

## Getting Started

### Install the native library

#### Option 1: Download a package from GitHub Releases

Choose the [WireBridge Native v1.0.0](https://github.com/IamPierrot/wirebridge-native/releases/tag/v1.0.0) package that matches your system. Each includes `libwirebridge.so.1`, its headers and `wirebridge.pc`. No CMake build is needed.

| Distribution | Wireshark | Download |
| --- | --- | --- |
| Debian 13 (amd64) | 4.4.x | [Debian package (.deb)](https://github.com/IamPierrot/wirebridge-native/releases/download/v1.0.0/wirebridge_1.0.0-1_debian13-ws4.4_amd64.deb) |
| Arch Linux (x86_64) | 5.0.x | [Arch package (.pkg.tar.zst)](https://github.com/IamPierrot/wirebridge-native/releases/download/v1.0.0/wirebridge-1.0.0-1-x86_64.pkg.tar.zst) |

Run the command for your system in the download directory:

```sh
# Debian 13 (amd64)
sudo apt install build-essential tshark ./wirebridge_*_amd64.deb

# Arch Linux (x86_64)
sudo pacman -S --needed go base-devel
sudo pacman -U ./wirebridge-*-x86_64.pkg.tar.zst
```

Check that `pkg-config --modversion wirebridge` prints a version. If you're upgrading from `v0.1.0-beta.1`, install this dependency before rebuilding your plugin. The beta bundled the C sources.

#### Option 2: Install the native library from source

If no package matches your system, install CMake 3.21+ and the Wireshark development files (`libwireshark-dev` on Debian or `wireshark-cli` on Arch). Download and extract the [v1.0.0 source archive](https://github.com/IamPierrot/wirebridge-native/archive/refs/tags/v1.0.0.tar.gz), then run:

```sh
cd wirebridge-native-1.0.0
cmake -S . -B build -DCMAKE_INSTALL_PREFIX="$HOME/.local" -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build
cmake --install build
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
go get github.com/IamPierrot/wirebridge-go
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
