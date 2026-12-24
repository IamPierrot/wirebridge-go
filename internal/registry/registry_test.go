package registry

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

func spec(filter string, port uint32) model.ProtocolSpec {
	return model.ProtocolSpec{
		Name: filter + " protocol", ShortName: strings.ToUpper(filter), Filter: filter,
		Fields:   []model.FieldSpec{{ID: 1, Name: "Value", Filter: filter + ".value", Type: model.FieldUint8}},
		Bindings: []model.Binding{{Table: "udp.port", Uint: port}},
		Heuristics: []model.HeuristicBinding{{Name: filter + "_udp", Parent: "udp", Enabled: true,
			Match: func(p model.Packet) (bool, error) { return len(p.Data) > 0 && p.Data[0] == 42, nil }}},
		Dissect: func(p model.Packet) (model.Result, error) {
			if len(p.Data) == 0 {
				return model.Result{}, nil
			}
			return model.Result{Accepted: true, Consumed: len(p.Data), Fields: []model.ResultField{{ID: 1, Length: 1}}}, nil
		},
	}
}

func packet() model.Packet {
	return model.Packet{Number: 1, CapturedLength: 1, ReportedLength: 1, Data: []byte{42}}
}

func frozen(t testing.TB, specs ...model.ProtocolSpec) *registry {
	t.Helper()
	r := new(registry)
	for _, s := range specs {
		if err := r.register(s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.freeze(); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestFreezeCopiesAndOrders(t *testing.T) {
	var r registry
	first := spec("zz", 1)
	second := spec("aa", 2)
	var order string
	first.Setup = func() error {
		order += "z"
		if !errors.Is(r.register(second), ErrRegistry) {
			t.Fatal("registration during Setup")
		}
		if _, err := r.freeze(); !errors.Is(err, ErrRegistry) {
			t.Fatal("recursive freeze published incomplete state")
		}
		return nil
	}
	second.Setup = func() error { order += "a"; return nil }
	for _, s := range []model.ProtocolSpec{first, second} {
		if err := r.register(s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.dispatch(0, packet(), true); !errors.Is(err, ErrRegistry) {
		t.Fatal("dispatched before setup")
	}
	first.Fields[0].ID, first.Bindings[0].Uint, first.Heuristics[0].Match = 2, 0, nil
	for range 2 {
		s, err := r.freeze()
		if err != nil || len(s) != 2 || order != "za" || s[0].Filter != "zz" || s[1].Filter != "aa" {
			t.Fatalf("setup order %q, specs %+v, error %v", order, s, err)
		}
		if s[0].Fields[0].ID != 1 || s[0].Bindings[0].Uint != 1 || s[0].Heuristics[0].Match == nil {
			t.Fatal("descriptors shared mutable slices")
		}
		s[0].Fields[0].ID, s[0].Bindings[0].Uint, s[0].Heuristics[0].Match = 0, 0, nil
	}
	if !errors.Is(r.register(spec("late", 3)), ErrRegistry) {
		t.Fatal("registration after freeze")
	}
	for i, want := range []string{"ZZ", "AA"} {
		got, err := r.dispatch(i, packet(), true)
		if err != nil || !got.Accepted || got.Protocol != want || got.Fields[0].ID != 1 {
			t.Fatalf("dispatch %d: %+v %v", i, got, err)
		}
		if ok, err := r.match(i, 0, packet()); !ok || err != nil {
			t.Fatalf("heuristic slot %d: %t %v", i, ok, err)
		}
	}
}

func TestFailedSetupPublishesNothing(t *testing.T) {
	problem := errors.New("startup failed")
	for _, panicSetup := range []bool{true, false} {
		var r registry
		bad := spec("bad", 2)
		bad.Setup = func() error {
			if panicSetup {
				panic("private data")
			}
			return problem
		}
		for _, s := range []model.ProtocolSpec{spec("ok", 1), bad} {
			if err := r.register(s); err != nil {
				t.Fatal(err)
			}
		}
		s, err := r.freeze()
		if s != nil || !errors.Is(err, ErrCallback) || !panicSetup && !errors.Is(err, problem) || strings.Contains(err.Error(), "private data") {
			t.Fatalf("setup failure: %v, %+v", err, s)
		}
		if s, err := r.freeze(); s != nil || err == nil {
			t.Fatal("retried failed startup")
		}
		r.reset()
		if _, err := r.dispatch(0, packet(), true); !errors.Is(err, ErrRegistry) {
			t.Fatal("published partial registry")
		}
	}
}

func TestConflictsAreAtomic(t *testing.T) {
	for label, change := range map[string]func(*model.ProtocolSpec){
		"name":      func(s *model.ProtocolSpec) { s.Name = "aa protocol" },
		"short":     func(s *model.ProtocolSpec) { s.ShortName = "AA" },
		"protocol":  func(s *model.ProtocolSpec) { s.Filter = "aa"; s.Fields = nil },
		"namespace": func(s *model.ProtocolSpec) { s.Filter = "aa.value"; s.Fields = nil },
		"field": func(s *model.ProtocolSpec) {
			s.Fields = append(s.Fields, model.FieldSpec{ID: 2, Filter: "bb.value", Name: "X"})
		},
		"binding":    func(s *model.ProtocolSpec) { s.Bindings[0].Uint = 1 },
		"duplicate":  func(s *model.ProtocolSpec) { s.Bindings = append(s.Bindings, s.Bindings[0]) },
		"heuristic":  func(s *model.ProtocolSpec) { s.Heuristics[0].Name = "aa_udp"; s.Heuristics[0].Parent = "tcp" },
		"local name": func(s *model.ProtocolSpec) { s.Heuristics = append(s.Heuristics, s.Heuristics[0]) },
		"string": func(s *model.ProtocolSpec) {
			s.Bindings = []model.Binding{{Table: "media_type", Kind: model.BindingString, String: "text/ex"}}
		},
		"kind": func(s *model.ProtocolSpec) {
			s.Bindings = []model.Binding{{Table: "dynamic", Kind: model.BindingString, String: "ex"}}
		},
	} {
		var r registry
		a, bad := spec("aa", 1), spec("bb", 2)
		a.Bindings = append(a.Bindings, model.Binding{Table: "media_type", Kind: model.BindingString, String: "text/ex"}, model.Binding{Table: "dynamic", Uint: 5})
		if err := r.register(a); err != nil {
			t.Fatal(err)
		}
		change(&bad)
		if !errors.Is(r.register(bad), ErrRegistry) {
			t.Errorf("accepted duplicate %s", label)
		}
		if err := r.register(spec("bb", 2)); err != nil {
			t.Errorf("%s poisoned next registration: %v", label, err)
		}
	}
}

func TestAggregateLimits(t *testing.T) {
	var r registry
	for i := range model.MaxProtocols + 1 {
		s := spec(fmt.Sprintf("p%d", i), uint32(i))
		if i == model.MaxHeuristics && !errors.Is(r.register(s), ErrRegistry) {
			t.Fatal("accepted too many heuristic callbacks")
		}
		if i >= model.MaxHeuristics {
			s.Heuristics = nil
		}
		if err := r.register(s); (err == nil) != (i < model.MaxProtocols) {
			t.Fatalf("slot %d: %v", i, err)
		}
	}
}

func FuzzRegistry(f *testing.F) {
	f.Add("alpha", uint32(1), uint32(9000), "udp")
	f.Add("a\x00b", ^uint32(0), ^uint32(0), "unknown")
	f.Fuzz(func(t *testing.T, filter string, id, port uint32, parent string) {
		if len(filter) > model.MaxString+1 {
			return
		}
		var r registry
		s := spec(filter, port)
		s.Fields[0].ID = model.FieldID(id)
		s.Heuristics[0].Parent = parent
		if err := r.register(s); err != nil {
			if !errors.Is(err, ErrRegistry) {
				t.Fatal(err)
			}
			return
		}
		if r.register(s) == nil {
			t.Fatal("registered duplicate")
		}
		s.Fields[0].ID++
		specs, err := r.freeze()
		if err != nil || len(specs) != 1 || specs[0].Fields[0].ID != model.FieldID(id) {
			t.Fatal("unstable snapshot")
		}
		_, err = r.dispatch(0, packet(), true)
		if id == 1 && err != nil || id != 1 && !errors.Is(err, ErrResult) {
			t.Fatalf("field ID %d dispatch: %v", id, err)
		}
	})
}
