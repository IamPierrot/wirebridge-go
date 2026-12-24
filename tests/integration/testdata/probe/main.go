// This test-only plugin deliberately returns broken results to a real host.
package main

import (
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"strings"

	wb "github.com/IamPierrot/wirebridge-go"
)

func init() {
	setups := 0
	spec := wb.ProtocolSpec{
		Name: "WireBridge Probe", ShortName: "WBPROBE", Filter: "wbprobe",
		Fields: []wb.FieldSpec{
			{ID: 1, Name: "Operation", Filter: "wbprobe.op", Type: wb.FieldUint8},
			{ID: 2, Name: "Text", Filter: "wbprobe.text", Type: wb.FieldCString},
			{ID: 3, Name: "Group", Filter: "wbprobe.group", Type: wb.FieldNone},
		},
		Bindings: []wb.Binding{
			{Table: "udp.port", Kind: wb.BindingUint, Uint: 49005},
			{Table: "ethertype", Kind: wb.BindingUint, Uint: 0x88b5},
		},
		Setup: func() error {
			setups++
			return nil
		},
		Dissect: func(p wb.Packet) (wb.Result, error) {
			if setups != 1 || len(p.Data) == 0 {
				return wb.Result{}, nil
			}
			if p.Data[0] != 'M' {
				return malformed(p.Data[0])
			}
			info := fmt.Sprintf("%d %s %s %t %d %d %d/%d %t %s", p.Number, p.Src, p.Dst,
				p.HasPorts, p.SrcPort, p.DstPort, p.CapturedLength, p.ReportedLength,
				p.Visited, strings.Join(p.Layers, ":"))
			result := wb.Result{Accepted: true, Consumed: len(p.Data), Info: info}
			if p.CapturedLength == p.ReportedLength {
				result.Fields = []wb.ResultField{{ID: 1, Length: 1}}
			}
			return result, nil
		},
	}
	// The first binding is valid even when the second is not. A failed
	// registration must never leave it active.
	switch os.Getenv("WB_INVALID") {
	case "field":
		spec.Fields[1].ID = 1
	case "duplicate":
		spec.Bindings[1] = spec.Bindings[0]
	case "table":
		spec.Bindings[1].Table = "wbprobe.missing"
	case "kind":
		spec.Bindings[1].Table = "media_type"
	case "range":
		spec.Bindings[1].Uint = 65536
	case "parent":
		spec.Heuristics = []wb.HeuristicBinding{{
			Parent: "wbprobe_missing", Name: "wbprobe_invalid", Enabled: true,
			Match: func(wb.Packet) (bool, error) { return true, nil },
		}}
	case "setup":
		spec.Setup = func() error { panic("probe setup panic") }
	case "heuristic":
		spec.Heuristics = []wb.HeuristicBinding{{
			Parent: "udp", Name: "wbprobe_udp", Enabled: true,
			Match: func(p wb.Packet) (bool, error) {
				switch p.Number {
				case 8:
					panic("probe match panic")
				case 9:
					return true, errors.New("probe match error")
				}
				return false, nil
			},
		}}
	}
	if err := wb.Register(spec); err != nil {
		log.Printf("wbprobe registration: %v", err)
	}
}

func malformed(op byte) (wb.Result, error) {
	// Prefix valid output to detect validation that partially mutates EPAN.
	field := wb.ResultField{ID: 1, Length: 1}
	r := wb.Result{Accepted: true, Consumed: 2, Protocol: "BROKEN", Info: "BROKEN", Fields: []wb.ResultField{field}}
	switch op {
	case 0:
		panic("probe dissection panic")
	case 1:
		return r, errors.New("probe dissection error")
	case 2:
		r.Consumed = 0
	case 3:
		r.Consumed = 3
	case 4:
		field.ID = 999
	case 5:
		field.Offset = -1
	case 6:
		field.Offset = math.MaxInt
	case 7:
		field.Length = 2
	case 8:
		field.ID, field.Length = 2, 2 // missing NUL
	case 9:
		for range 32 {
			field = wb.ResultField{ID: 3, Length: 1, Children: []wb.ResultField{field}}
		}
	case 10:
		for range 4096 {
			r.Fields = append(r.Fields, field)
		}
	case 11:
		field.ID = 3
		field.Children = []wb.ResultField{{ID: 1, Offset: 2, Length: 1}}
	case 12:
		r.Info = "bad\x00column"
	case 13:
		r.Accepted = false
	case 14:
		field.Length = -1
	case 15:
		field.ID = 3
		field.Children = make([]wb.ResultField, 1)
		field.Children[0] = field
	}
	r.Fields = append(r.Fields, field)
	return r, nil
}

func main() {}
