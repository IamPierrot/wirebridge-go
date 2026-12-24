package main

import (
	"encoding/binary"
	"os"

	wb "github.com/IamPierrot/wirebridge-go"
)

func init() {
	for _, name := range []string{"wbtcp", "wbalternate"} {
		bindings := []wb.Binding{{Table: "tcp.port", Kind: wb.BindingDecodeAs}}
		if table := os.Getenv("WB_INVALID"); table != "" {
			bindings = append(bindings, wb.Binding{Table: table, Kind: wb.BindingDecodeAs})
		}
		if err := wb.Register(wb.ProtocolSpec{
			Name: "WireBridge TCP " + name, ShortName: "Test " + name, Filter: name,
			Bindings: bindings,
			Fields:   []wb.FieldSpec{{ID: 1, Name: "Message", Filter: name + ".message", Type: wb.FieldString}},
			Dissect:  dissect,
		}); err != nil {
			panic(err)
		}
	}
}

// Each PDU starts with the big-endian length of its text.
func dissect(p wb.Packet) (wb.Result, error) {
	r := wb.Result{Accepted: true, Consumed: len(p.Data)}
	for offset := 0; offset < len(p.Data); {
		tail := p.Data[offset:]
		need := wb.DesegmentOneMoreSegment
		if len(tail) >= 2 {
			size := int(binary.BigEndian.Uint16(tail))
			if size <= len(tail)-2 {
				r.Fields = append(r.Fields, wb.ResultField{ID: 1, Offset: offset + 2, Length: size})
				offset += 2 + size
				continue
			}
			need = 2 + size - len(tail)
		}
		if p.CanDesegment {
			r.DesegmentOffset, r.DesegmentLength = offset, need
		} else if offset == 0 {
			return wb.Result{}, nil
		} else {
			r.Consumed = offset
		}
		break
	}
	return r, nil
}

func main() {}
