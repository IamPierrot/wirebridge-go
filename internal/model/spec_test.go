package model

import (
	"math"
	"strings"
	"testing"
)

func spec() ProtocolSpec {
	return ProtocolSpec{Name: "Example protocol", ShortName: "EX", Filter: "ex",
		Fields:  []FieldSpec{{ID: 1, Name: "Type", Filter: "ex.type", Type: FieldUint8}},
		Dissect: func(Packet) (Result, error) { return Result{}, nil },
	}
}

func TestDescriptorValidation(t *testing.T) {
	for _, filter := range []string{"", "x", "eq", "all_ne", "true", "infinity", "NaN", "Ex", "0x", "ex.", "ex..type", ".ex", "ex type", "ex\x00type", strings.Repeat("a", MaxString+1)} {
		s := spec()
		s.Filter = filter
		s.Fields = nil
		if _, err := ValidateSpec(s); err == nil {
			t.Errorf("accepted protocol filter %q", filter)
		}
	}
	for name, mutate := range map[string]func(*ProtocolSpec){
		"long name":    func(s *ProtocolSpec) { s.Name = " \t" },
		"short name":   func(s *ProtocolSpec) { s.ShortName = "\xff" },
		"nil callback": func(s *ProtocolSpec) { s.Dissect = nil },
		"field name":   func(s *ProtocolSpec) { s.Fields[0].Name = "bad\x00name" },
		"prefix":       func(s *ProtocolSpec) { s.Fields[0].Filter = "extra.type" },
		"blurb":        func(s *ProtocolSpec) { s.Fields[0].Blurb = strings.Repeat("a", MaxString+1) },
		"duplicate ID": func(s *ProtocolSpec) {
			s.Fields = append(s.Fields, FieldSpec{ID: 1, Name: "Other", Filter: "ex.other"})
		},
		"type":          func(s *ProtocolSpec) { s.Fields[0].Type = math.MaxUint16 },
		"encoding":      func(s *ProtocolSpec) { s.Fields[0].Encoding = math.MaxUint8 },
		"display":       func(s *ProtocolSpec) { s.Fields[0].Display = math.MaxUint8 },
		"field count":   func(s *ProtocolSpec) { s.Fields = make([]FieldSpec, MaxFields+1) },
		"binding count": func(s *ProtocolSpec) { s.Bindings = make([]Binding, MaxFields+1) },
		"nil match":     func(s *ProtocolSpec) { s.Heuristics = []HeuristicBinding{{Name: "ex_udp", Parent: "udp"}} },
		"cache bytes":   func(s *ProtocolSpec) { s.Cache = CachePolicy{Enabled: true, MaxEntries: 1} },
		"cache count":   func(s *ProtocolSpec) { s.Cache = CachePolicy{Enabled: true, MaxBytes: 1} },
		"negative":      func(s *ProtocolSpec) { s.Cache.MaxBytes = -1 },
	} {
		s := spec()
		mutate(&s)
		if _, err := ValidateSpec(s); err == nil {
			t.Errorf("accepted invalid %s", name)
		}
	}
}

func TestFieldMatrix(t *testing.T) {
	for typ := FieldNone; typ <= FieldBytes; typ++ {
		for display := DisplayNone; display <= DisplayHex; display++ {
			for enc := EncodingDefault; enc <= EncodingASCII; enc++ {
				want := display == DisplayNone && enc == EncodingDefault
				switch typ {
				case FieldBool:
					want = display == DisplayNone && enc <= EncodingLittleEndian
				case FieldString, FieldCString:
					want = display == DisplayNone && (enc == EncodingDefault || enc >= EncodingUTF8)
				case FieldUint8, FieldUint16, FieldUint32, FieldUint64, FieldInt8, FieldInt16, FieldInt32, FieldInt64:
					want = enc <= EncodingLittleEndian && (typ < FieldInt8 || display != DisplayHex)
				}
				s := spec()
				s.Fields[0].Type, s.Fields[0].Display, s.Fields[0].Encoding = typ, display, enc
				got, err := ValidateSpec(s)
				if (err == nil) != want || want && got[1] != typ {
					t.Fatalf("type %d display %d encoding %d: index=%v error=%v", typ, display, enc, got, err)
				}
			}
		}
	}
}

func TestTypedBindings(t *testing.T) {
	for _, b := range []Binding{
		{Table: "udp.port", Uint: 65535}, {Table: "tcp.port"}, {Table: "ethertype", Uint: 0x800},
		{Table: "ip.proto", Uint: 255}, {Table: "media_type", Kind: BindingString, String: "application/x-ex"},
		{Table: "dynamic.table", Uint: math.MaxUint32},
		{Table: "tcp.port", Kind: BindingDecodeAs},
	} {
		if !validBinding(b) {
			t.Errorf("unexpectedly rejected %+v", b)
		}
	}
	for _, b := range []Binding{
		{}, {Table: "udp.port == 9000"}, {Table: "tcp.port", Uint: 65536}, {Table: "ip.proto", Uint: 256},
		{Table: "ethertype", Uint: 65536}, {Table: "udp.port", Kind: BindingString, String: "9000"},
		{Table: "media_type", Uint: 1}, {Table: "media_type", Kind: BindingString},
		{Table: "media_type", Kind: BindingString, String: "bad\x00"}, {Table: "foo", Kind: math.MaxUint8},
		{Table: "tcp.port", Kind: BindingDecodeAs, Uint: 123}, {Table: "foo", Kind: BindingDecodeAs, String: "x"},
		{Table: "foo", Kind: BindingString, Uint: 3, String: "x"}, {Table: "foo", String: "x"},
	} {
		if validBinding(b) {
			t.Errorf("accepted %+v", b)
		}
	}
}
