package main

import (
	"fmt"
	"log"

	wb "github.com/IamPierrot/wirebridge-go"
)

func init() {
	err := wb.Register(wb.ProtocolSpec{
		Name: "WireBridge Preferences", ShortName: "WBPREFS", Filter: "wbprefs",
		Preferences: []wb.PreferenceSpec{
			{Name: "port", Title: "UDP port", Kind: wb.PreferencePort, Table: "udp.port", Uint: 49003},
			{Name: "tcp_port", Title: "TCP port", Kind: wb.PreferencePort, Table: "tcp.port", Uint: 49021},
			{Name: "sctp_port", Title: "SCTP port", Kind: wb.PreferencePort, Table: "sctp.port", Uint: 49022},
			{Name: "detect", Title: "Detect marker", Kind: wb.PreferenceBool},
			{Name: "limit", Title: "Limit", Kind: wb.PreferenceUint, Uint: 7},
			{Name: "label", Title: "Label", Kind: wb.PreferenceString, String: "default"},
		},
		Bindings: []wb.Binding{{Table: "udp.port", Uint: 49002}},
		Heuristics: []wb.HeuristicBinding{{
			Parent: "udp", Name: "wbprefs_udp", Enabled: true,
			Match: func(p wb.Packet) (bool, error) {
				return p.Preferences.Bool("detect") && string(p.Data) == "WBh", nil
			},
		}},
		Cache: wb.CachePolicy{Enabled: true, MaxEntries: 16, MaxBytes: 8192},
		Dissect: func(p wb.Packet) (wb.Result, error) {
			v := p.Preferences
			info := fmt.Sprintf("%s %d %t %d", v.String("label"), v.Uint("limit"), v.Bool("detect"), v.Uint("port"))
			return wb.Result{Accepted: true, Consumed: len(p.Data), Info: info}, nil
		},
	})
	if err != nil {
		log.Printf("wbprefs registration: %v", err)
	}
}

func main() {}
