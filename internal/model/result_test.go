package model

import (
	"math"
	"strings"
	"testing"
)

func TestPacketValidation(t *testing.T) {
	data := make([]byte, MaxPayload+1)
	p := Packet{Data: data[:MaxPayload], CapturedLength: MaxPayload, ReportedLength: MaxPayload + 1,
		Layers: make([]string, MaxLayers), Src: strings.Repeat("a", MaxString)}
	if err := ValidatePacket(p); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Packet{
		{Data: data, CapturedLength: len(data)}, {Data: data[:1]}, {CapturedLength: -1}, {ReportedLength: -1},
		{Layers: make([]string, MaxLayers+1)}, {Layers: []string{"bad\x00"}}, {Src: "\xff"},
		{Dst: strings.Repeat("a", MaxString+1)}, {StringSelector: "\x00"},
	} {
		if err := ValidatePacket(bad); err == nil {
			t.Errorf("accepted invalid metadata (captured %d)", bad.CapturedLength)
		}
	}
}

func TestIntegerWidths(t *testing.T) {
	for typ, width := range map[FieldType]int{
		FieldBool: 1, FieldUint8: 1, FieldInt8: 1, FieldUint16: 2, FieldInt16: 2,
		FieldUint32: 4, FieldInt32: 4, FieldUint64: 8, FieldInt64: 8,
	} {
		fields := Fields{1: typ}
		for n := 0; n <= 9; n++ {
			r := Result{Accepted: true, Consumed: 9, Fields: []ResultField{{ID: 1, Length: n}}}
			if err := fields.Validate(r, make([]byte, 9)); (err == nil) != (n == width) {
				t.Errorf("type %d length %d: %v", typ, n, err)
			}
		}
	}
}

func TestFieldRanges(t *testing.T) {
	fields := Fields{1: FieldBytes, 2: FieldString, 3: FieldCString, 4: FieldNone}
	data := []byte("x\x00y\x00")
	for _, tc := range []struct {
		id     FieldID
		off, n int
		want   bool
	}{
		{1, 0, 4, true}, {1, -1, 1, false}, {1, 2, -1, false}, {1, math.MaxInt, 1, false},
		{1, 1, math.MaxInt, false}, {1, 3, 2, false}, {1, 4, 0, true}, {1, 5, 0, false},
		{2, 0, 1, true}, {2, 0, 0, true}, {2, 0, 4, true}, {3, 0, 0, false}, {3, 0, 1, false},
		{3, 1, 1, true}, {3, 0, 4, false}, {3, 2, 2, true}, {4, 0, 0, true}, {99, 0, 1, false},
	} {
		r := Result{Accepted: true, Consumed: 4, Fields: []ResultField{{ID: tc.id, Offset: tc.off, Length: tc.n}}}
		if err := fields.Validate(r, data); (err == nil) != tc.want {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestBatchLimits(t *testing.T) {
	fields := Fields{0: FieldNone}
	data := []byte{1}
	r := Result{Accepted: true, Consumed: 1, Protocol: strings.Repeat("a", MaxString)}
	check := func(ok bool) {
		t.Helper()
		if err := fields.Validate(r, data); (err == nil) != ok {
			t.Fatalf("expected valid=%t, got %v", ok, err)
		}
	}
	check(true)
	r.Info = "bad\x00value"
	check(false)
	r.Info, r.Protocol = "", r.Protocol+"a"
	check(false)
	r.Protocol = "\xff"
	check(false)
	r.Protocol = ""
	for _, n := range []int{0, -1, 2, math.MaxInt} {
		r.Consumed = n
		check(false)
	}
	r.Consumed = 1
	for range MaxDepth {
		r.Fields = []ResultField{{Children: r.Fields}}
	}
	check(true)
	r.Fields = []ResultField{{Children: r.Fields}}
	check(false)
	r.Fields = []ResultField{{Children: make([]ResultField, MaxFields-1)}}
	check(true)
	r.Fields = append(r.Fields, ResultField{})
	check(false)
	r.Fields = []ResultField{{}}
	r.Fields[0].Children = r.Fields
	check(false)
	r.Accepted = false
	check(true)
}

func FuzzValidateResult(f *testing.F) {
	f.Add([]byte("x\x00"), 0, 2, 2, uint16(FieldCString), uint8(1))
	f.Add([]byte{1}, 1, math.MaxInt, 1, uint16(FieldUint8), uint8(MaxDepth+1))
	f.Fuzz(func(t *testing.T, data []byte, off, length, consumed int, typ uint16, depth uint8) {
		fields := Fields{0: FieldNone, 1: FieldType(typ)}
		r := Result{Accepted: true, Consumed: consumed, Fields: []ResultField{{ID: 1, Offset: off, Length: length}}}
		for i := 1; i < int(depth); i++ {
			r.Fields = []ResultField{{Children: r.Fields}}
		}
		if err := fields.Validate(r, data); err == nil {
			if consumed < 1 || consumed > len(data) || depth > MaxDepth || typ > uint16(FieldExpert) || off < 0 || length < 0 || off > len(data)-length {
				t.Fatal("accepted invalid batch")
			}
			_ = data[off : off+length]
		}
	})
}

func FuzzCStringRange(f *testing.F) {
	f.Add([]byte("test\x00"))
	f.Add([]byte("\x00\x00"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		want := len(data) != 0 && data[len(data)-1] == 0
		for i := 0; i+1 < len(data); i++ {
			if data[i] == 0 {
				want = false
				break
			}
		}
		if validRange(FieldCString, data) != want {
			t.Fatal("wrong string terminator boundary")
		}
	})
}
