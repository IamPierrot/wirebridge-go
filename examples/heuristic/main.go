// Recognize a three-byte message by UDP port, HTTP media type or UDP heuristic.
package main

import (
	"log"

	wb "github.com/IamPierrot/wirebridge-go"
)

func match(p wb.Packet) (bool, error) {
	return len(p.Data) == 3 && p.Data[0] == 'W' && p.Data[1] == 'B', nil
}

func init() {
	err := wb.Register(wb.ProtocolSpec{
		Name: "WireBridge Message", ShortName: "WBGUESS", Filter: "wbguess",
		Fields: []wb.FieldSpec{
			{ID: 1, Name: "Code", Filter: "wbguess.code", Type: wb.FieldString, Encoding: wb.EncodingASCII},
		},
		Bindings: []wb.Binding{
			{Table: "udp.port", Kind: wb.BindingUint, Uint: 49002},
			{Table: "media_type", Kind: wb.BindingString, String: "application/x-wirebridge"},
		},
		Heuristics: []wb.HeuristicBinding{
			{Parent: "udp", Name: "wbguess_udp", Enabled: true, Match: match},
		},
		Cache: wb.CachePolicy{Enabled: true, MaxEntries: 32, MaxBytes: 64 << 10},
		Dissect: func(p wb.Packet) (wb.Result, error) {
			if ok, err := match(p); !ok || err != nil {
				return wb.Result{}, err
			}
			return wb.Result{
				Accepted: true, Consumed: len(p.Data), Info: "WireBridge message",
				Fields: []wb.ResultField{{ID: 1, Offset: 2, Length: 1}},
			}, nil
		},
	})
	if err != nil {
		log.Printf("wbguess registration: %v", err)
	}
}

func main() {}
