// Build with CGO_ENABLED=1 go build -buildmode=c-shared -o minimal.so .
package main

import (
	"log"

	wb "github.com/IamPierrot/wirebridge-go"
)

func init() {
	err := wb.Register(wb.ProtocolSpec{
		Name: "WireBridge Minimal", ShortName: "WBMINI", Filter: "wbmini",
		Bindings: []wb.Binding{{Table: "udp.port", Kind: wb.BindingUint, Uint: 9000}},
		Dissect: func(p wb.Packet) (wb.Result, error) {
			if len(p.Data) < 13 || p.Data[0] != 0x2a {
				return wb.Result{}, nil
			}
			return wb.Result{Accepted: true, Consumed: len(p.Data)}, nil
		},
	})
	if err != nil {
		log.Printf("wbmini registration: %v", err)
	}
}

func main() {}
