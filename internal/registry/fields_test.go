package registry

import "testing"

func TestExtendedFieldSnapshot(t *testing.T) {
	s := spec("ex", 1000)
	s.Fields[0].Values = map[uint64]string{42: "answer"}
	var r registry
	if err := r.register(s); err != nil {
		t.Fatal(err)
	}
	s.Fields[0].Values[42] = "caller mutation"
	for range 2 {
		out, err := r.freeze()
		if err != nil {
			t.Fatal(err)
		}
		if out[0].Fields[0].Values[42] != "answer" {
			t.Fatal("registered value strings shared with caller or earlier snapshot")
		}
		delete(out[0].Fields[0].Values, 42)
	}
}
