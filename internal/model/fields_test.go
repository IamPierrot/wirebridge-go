package model

import (
	"math"
	"strings"
	"testing"
)

func TestExtendedFieldRegistration(t *testing.T) {
	s := spec()
	for _, bad := range []FieldSpec{
		{Type: FieldIPv4, Encoding: EncodingLittleEndian}, {Type: FieldIPv6, Display: DisplayHex},
		{Type: FieldMAC, Encoding: EncodingASCII}, {Type: FieldTime, Encoding: EncodingUTF8},
		{Type: FieldFloat, Display: DisplayDecimal}, {Type: FieldDouble, Bitmask: 1},
		{Type: FieldBool, Bitmask: 256}, {Type: FieldUint32, Bitmask: 1 << 32},
		{Type: FieldUint8, Values: map[uint64]string{256: "overflow"}},
		{Type: FieldUint8, Bitmask: 0x50, Values: map[uint64]string{2: "masked out"}},
		{Type: FieldUint64, Values: map[uint64]string{1: "bad\x00label"}},
		{Type: FieldBits, Bitmask: 1}, {Type: FieldBits, Encoding: EncodingLittleEndian},
		{Type: FieldInt64, Values: map[uint64]string{0: "zero"}},
		{Type: FieldBytes, Group: GroupProtocol}, {Type: FieldExpert, Severity: SeverityError},
		{Type: FieldExpert, Severity: 255, Group: GroupChecksum},
		{Type: FieldExpert, Group: 255, Severity: SeverityWarning},
		{Type: FieldExpert, Group: GroupSecurity, Severity: SeverityWarning, Bitmask: 1},
	} {
		bad.Name, bad.Filter = "Field", "ex.field"
		s.Fields[0] = bad
		if _, err := ValidateSpec(s); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	labels := make(map[uint64]string, MaxFields)
	for n := range MaxFields {
		labels[uint64(n)] = "label"
	}
	s.Fields[0] = FieldSpec{Name: "Wide", Filter: "ex.wide", Type: FieldUint64, Values: labels}
	if _, err := ValidateSpec(s); err != nil {
		t.Fatal(err)
	}
	s.Fields = append(s.Fields, FieldSpec{ID: 2, Name: "Next", Filter: "ex.next", Type: FieldUint8, Values: map[uint64]string{0: "zero"}})
	if _, err := ValidateSpec(s); err == nil {
		t.Fatal("unbounded protocol label table")
	}
}

func TestExtendedFieldRanges(t *testing.T) {
	data := make([]byte, 16)
	check := func(typ FieldType, field ResultField, ok bool) {
		t.Helper()
		r := Result{Accepted: true, Consumed: len(data), Fields: []ResultField{field}}
		if err := (Fields{0: typ}).Validate(r, data); (err == nil) != ok {
			t.Fatalf("type %d, field %+v: want valid=%t, got %v", typ, field, ok, err)
		}
	}
	for typ, n := range map[FieldType]int{FieldIPv4: 4, FieldIPv6: 16, FieldMAC: 6, FieldFloat: 4, FieldDouble: 8, FieldTime: 4} {
		check(typ, ResultField{Length: n}, true)
		check(typ, ResultField{Length: n - 1}, false)
	}
	check(FieldTime, ResultField{Length: 8}, true)
	check(FieldBits, ResultField{BitOffset: 7, BitLength: 64, Length: 9}, true)
	for _, bad := range []ResultField{
		{BitOffset: 7, BitLength: 64, Length: 8}, {BitOffset: 8, BitLength: 1, Length: 2},
		{BitLength: 65, Length: 9}, {Length: 1}, {BitLength: 8, Length: 2},
		{BitLength: 8, Length: 1, Offset: 16}, {BitLength: 8, Length: 1, Value: Value{kind: FieldUint64}},
	} {
		check(FieldBits, bad, false)
	}
	check(FieldUint8, ResultField{BitLength: 2, Length: 1}, false)
	check(FieldExpert, ResultField{Offset: 16}, true)
	for _, bad := range []ResultField{
		{Generated: true}, {Children: []ResultField{{}}}, {Value: Value{kind: FieldString, data: "wrong"}},
		{Value: Value{kind: FieldExpert, data: " "}}, {Value: Value{kind: FieldExpert, data: "\xff"}},
		{Offset: 16, Length: 1, Value: Value{kind: FieldExpert, data: "message"}},
	} {
		check(FieldExpert, bad, false)
	}
	for _, tc := range []struct {
		typ FieldType
		v   Value
		ok  bool
	}{
		{FieldUint8, Value{kind: FieldUint64}, true}, {FieldUint8, Value{kind: FieldUint64, number: 256}, false},
		{FieldInt8, Value{kind: FieldInt64, number: math.MaxUint64 - 127}, true},
		{FieldInt8, Value{kind: FieldInt64, number: math.MaxUint64 - 128}, false},
		{FieldInt32, Value{kind: FieldInt64, number: 1 << 31}, false},
		{FieldInt64, Value{kind: FieldInt64, number: 1 << 63}, true},
		{FieldUint64, Value{kind: FieldInt64}, false}, {FieldBool, Value{kind: FieldUint64}, false},
		{FieldCString, Value{kind: FieldString}, true}, {FieldString, Value{kind: FieldString, data: "x\x00"}, false},
		{FieldBytes, Value{kind: FieldBytes, data: strings.Repeat("x", MaxString+1)}, false},
		{FieldTime, Value{kind: FieldTime, nanos: 1e9}, false}, {FieldIPv6, Value{kind: FieldIPv4, data: "ipv4"}, false},
		{FieldDouble, Value{kind: FieldFloat}, false}, {FieldNone, Value{kind: FieldBool}, false},
	} {
		check(tc.typ, ResultField{Offset: 16, Value: tc.v, Generated: true}, tc.ok)
		check(tc.typ, ResultField{Offset: math.MaxInt, Value: tc.v, Generated: true}, false)
	}
}
