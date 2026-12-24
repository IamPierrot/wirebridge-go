// Both protocols use field ID 1 and the same heuristic parent.
package main

import (
	"log"

	wb "github.com/IamPierrot/wirebridge-go"
)

func init() {
	register("wba", "WBA", 49003, 'A')
	register("wbb", "WBB", 49004, 'B')
}

func register(filter, short string, port uint32, marker byte) {
	err := wb.Register(wb.ProtocolSpec{
		Name: "WireBridge " + short, ShortName: short, Filter: filter,
		Fields: []wb.FieldSpec{
			{ID: 1, Name: "Value", Filter: filter + ".value", Type: wb.FieldString, Encoding: wb.EncodingASCII},
		},
		Bindings: []wb.Binding{{Table: "udp.port", Kind: wb.BindingUint, Uint: port}},
		Heuristics: []wb.HeuristicBinding{{
			Parent: "udp", Name: filter + "_udp", Enabled: true,
			Match: func(p wb.Packet) (bool, error) {
				return len(p.Data) == 2 && p.Data[0] == marker, nil
			},
		}},
		Dissect: func(p wb.Packet) (wb.Result, error) {
			if len(p.Data) != 2 || p.Data[0] != marker {
				return wb.Result{}, nil
			}
			return wb.Result{
				Accepted: true, Consumed: 2,
				Fields: []wb.ResultField{{ID: 1, Offset: 1, Length: 1}},
			}, nil
		},
	})
	if err != nil {
		log.Printf("%s registration: %v", filter, err)
	}
}

func main() {}
