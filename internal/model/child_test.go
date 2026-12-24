package model

import (
	"math"
	"strings"
	"testing"
)

func TestChildValidation(t *testing.T) {
	data := []byte{1, 2}
	check := func(calls []ChildCall) error {
		return Fields{}.Validate(Result{Accepted: true, Consumed: len(data), Calls: calls}, data)
	}
	good := ChildCall{Handle: "data", Offset: 1, Length: 1}
	calls := make([]ChildCall, MaxCalls)
	for i := range calls {
		calls[i] = good
	}
	calls[0] = ChildCall{Binding: Binding{Table: "ex.number", Uint: math.MaxUint32}, Length: 2}
	calls[1] = ChildCall{Binding: Binding{Table: "ex.name", Kind: BindingString, String: "xy"}, Length: 1}
	if err := check(calls); err != nil {
		t.Fatal(err)
	}
	if check(append(calls, good)) == nil {
		t.Fatal("accepted too many calls")
	}
	for _, bad := range []ChildCall{
		{Length: 1}, {Handle: "data"}, {Handle: "data", Offset: -1, Length: 1},
		{Handle: "data", Length: -1}, {Handle: "data", Offset: 2, Length: 1},
		{Handle: "data", Offset: 1, Length: math.MaxInt}, {Handle: "data", Offset: math.MaxInt, Length: 1},
		{Handle: "bad\x00name", Length: 1}, {Handle: strings.Repeat("x", MaxString+1), Length: 1},
		{Handle: "data", Binding: Binding{Table: "ex.number"}, Length: 1},
		{Binding: Binding{Table: "ip.proto", Uint: 256}, Length: 1},
		{Binding: Binding{Table: "media_type", Kind: BindingString, String: "bad\x00"}, Length: 1},
	} {
		if check([]ChildCall{good, bad}) == nil {
			t.Errorf("accepted invalid second call %+v", bad)
		}
	}
}

func TestChildTableDescriptors(t *testing.T) {
	for _, table := range []TableSpec{
		{Table: "bad table", Name: "Invalid"}, {Table: "ex.name", Name: "\x00"},
		{Table: "ex.number", Name: "Invalid", Kind: 2},
	} {
		s := spec()
		s.Tables = []TableSpec{table}
		if _, err := ValidateSpec(s); err == nil {
			t.Errorf("accepted invalid table %+v", table)
		}
	}
}
