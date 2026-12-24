package main

import (
	"fmt"
	"os"

	wb "github.com/IamPierrot/wirebridge-go"
)

const number = 0xfedcba98

var mode = os.Getenv("WB_INVALID")

func init() {
	// Register the leaf first: tables must exist by handoff, not by Register.
	register(wb.ProtocolSpec{
		Name: "WireBridge child leaf", ShortName: "WBLEAF", Filter: "wbleaf",
		Bindings: []wb.Binding{
			{Table: "wbparent.name", Kind: wb.BindingString, String: "E/T"},
			{Table: "udp.port", Uint: 49006},
			{Table: "media_type", Kind: wb.BindingString, String: "application/x-wb-child"},
		},
		Fields: []wb.FieldSpec{{ID: 1, Name: "Byte", Filter: "wbleaf.byte", Type: wb.FieldUint8}},
		Dissect: func(p wb.Packet) (wb.Result, error) {
			if len(p.Data) != 1 || p.ReportedLength != 1 {
				return wb.Result{}, nil
			}
			switch {
			case p.Selector == number && p.StringSelector == "E/T":
			case p.Selector == 49006 && p.StringSelector == "":
			case p.Selector == 49005 && p.StringSelector == "application/x-wb-child":
			default:
				return wb.Result{}, nil
			}
			return wb.Result{Accepted: true, Consumed: 1, Info: p.StringSelector,
				Fields: []wb.ResultField{{ID: 1, Length: 1}}}, nil
		},
	})
	register(wb.ProtocolSpec{
		Name: "WireBridge numeric child", ShortName: "WBNUM", Filter: "wbnum",
		Bindings: []wb.Binding{{Table: "wbparent.number", Uint: number}},
		Fields:   []wb.FieldSpec{{ID: 1, Name: "Body", Filter: "wbnum.body", Type: wb.FieldString}},
		Dissect: func(p wb.Packet) (wb.Result, error) {
			if p.Selector != number || string(p.Data) != "ET" || p.ReportedLength != 2 {
				return wb.Result{}, nil
			}
			return wb.Result{Accepted: true, Consumed: 2, Fields: []wb.ResultField{{ID: 1, Length: 2}},
				Calls: []wb.ChildCall{{Offset: 1, Length: 1, Binding: wb.Binding{Table: "wbparent.name", Kind: wb.BindingString, String: "E/T"}}}}, nil
		},
	})
	tables := []wb.TableSpec{
		{Table: "wbparent.number", Name: "Child number"},
		{Table: "wbparent.name", Name: "Child name", Kind: wb.BindingString},
	}
	if mode == "collision" {
		tables[0].Table = "udp.port"
	}
	register(wb.ProtocolSpec{
		Name: "WireBridge child parent", ShortName: "WBPARENT", Filter: "wbparent",
		Bindings: []wb.Binding{{Table: "udp.port", Uint: 49005}}, Tables: tables,
		Fields:  []wb.FieldSpec{{ID: 1, Name: "Tag", Filter: "wbparent.tag", Type: wb.FieldUint8}},
		Dissect: parent,
	})
}

func register(s wb.ProtocolSpec) {
	if err := wb.Register(s); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}

func parent(p wb.Packet) (wb.Result, error) {
	if len(p.Data) == 0 {
		return wb.Result{}, nil
	}
	r := wb.Result{Accepted: true, Consumed: len(p.Data), Info: "parent", Fields: []wb.ResultField{{ID: 1, Length: 1}}}
	switch {
	case p.Number == 15 && (mode == "cycle" || mode == "fanout"):
		self := wb.ChildCall{Handle: "wbparent", Length: len(p.Data)}
		r.Calls = []wb.ChildCall{self}
		if mode == "fanout" {
			r.Calls = append(r.Calls, self)
		}
	case p.Number == 15 && mode == "exception":
		r.Calls = []wb.ChildCall{{Handle: "udp", Length: 1}, {Handle: "data", Length: 1}}
	case p.Number == 16 && mode == "invalid":
		r.Calls = []wb.ChildCall{{Handle: "data", Length: p.ReportedLength}}
	case p.Number >= 19 && p.Number <= 22 && mode == "invalid":
		bad := []wb.ChildCall{
			{Handle: "wb_missing_handle", Length: 1},
			{Binding: wb.Binding{Table: "wb_missing_table"}, Length: 1},
			{Binding: wb.Binding{Table: "wbparent.name", Uint: 1}, Length: 1},
			{Binding: wb.Binding{Table: "wbparent.number", Kind: wb.BindingString, String: "x"}, Length: 1},
		}
		r.Calls = []wb.ChildCall{{Handle: "data", Length: 1}, bad[p.Data[0]]}
	case string(p.Data) == "META":
		r.Calls = []wb.ChildCall{
			{Handle: "data", Offset: 1, Length: 2},
			{Binding: wb.Binding{Table: "wbparent.number", Uint: number}, Offset: 1, Length: 2},
			{Binding: wb.Binding{Table: "wbparent.name", Kind: wb.BindingString, String: "e/t"}, Length: 1},
			{Binding: wb.Binding{Table: "udp.port", Uint: 49006}, Length: 1},
			{Binding: wb.Binding{Table: "media_type", Kind: wb.BindingString, String: "application/x-wb-child"}, Offset: 3, Length: 1},
			{Handle: "wbleaf", Length: 1},
		}
	default:
		return wb.Result{}, nil
	}
	return r, nil
}

func main() {}
