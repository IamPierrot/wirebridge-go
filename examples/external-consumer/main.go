package main

import (
	"log"

	wb "github.com/IamPierrot/wirebridge-go"
)

func init() {
	err := wb.Register(wb.ProtocolSpec{
		Name: "External WireBridge Consumer", ShortName: "WBEXT", Filter: "wbext",
		Fields: []wb.FieldSpec{
			{ID: 1, Name: "Kind", Filter: "wbext.kind", Type: wb.FieldUint8},
		},
		Bindings: []wb.Binding{{Table: "udp.port", Kind: wb.BindingUint, Uint: 9000}},
		Dissect: func(p wb.Packet) (wb.Result, error) {
			if len(p.Data) < 13 {
				return wb.Result{}, nil
			}
			return wb.Result{
				Accepted: true, Consumed: len(p.Data), Info: "External datagram",
				Fields: []wb.ResultField{{ID: 1, Length: 1}},
			}, nil
		},
	})
	if err != nil {
		log.Printf("wbext registration: %v", err)
	}
}

func main() {}
