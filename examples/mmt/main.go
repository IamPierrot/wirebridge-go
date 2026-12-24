// MMT is a synthetic protocol with a 13-byte big-endian header.
package main

import (
	"fmt"
	"log"

	wb "github.com/IamPierrot/wirebridge-go"
)

func init() {
	err := wb.Register(wb.ProtocolSpec{
		Name: "MMT Protocol", ShortName: "MMT", Filter: "mmt",
		Fields: []wb.FieldSpec{
			{ID: 1, Name: "Type", Filter: "mmt.type", Type: wb.FieldUint8, Display: wb.DisplayHex},
			{ID: 2, Name: "Connection ID", Filter: "mmt.conn_id", Type: wb.FieldUint32, Display: wb.DisplayHex, Encoding: wb.EncodingBigEndian},
			{ID: 3, Name: "Packet Number", Filter: "mmt.pkt_num", Type: wb.FieldUint64, Display: wb.DisplayDecimal, Encoding: wb.EncodingBigEndian},
		},
		Bindings: []wb.Binding{{Table: "udp.port", Kind: wb.BindingUint, Uint: 9000}},
		Dissect: func(p wb.Packet) (wb.Result, error) {
			if len(p.Data) < 13 {
				return wb.Result{}, nil
			}
			return wb.Result{
				Accepted: true, Consumed: len(p.Data), Protocol: "MMT",
				Info: fmt.Sprintf("Type: %d", p.Data[0]),
				Fields: []wb.ResultField{
					{ID: 1, Offset: 0, Length: 1},
					{ID: 2, Offset: 1, Length: 4},
					{ID: 3, Offset: 5, Length: 8},
				},
			}, nil
		},
	})
	if err != nil {
		log.Printf("mmt registration: %v", err)
	}
}

func main() {}
