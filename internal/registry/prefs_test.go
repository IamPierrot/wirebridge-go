package registry

import (
	"testing"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

func TestPreferencesCacheGeneration(t *testing.T) {
	s := cachedSpec("settings", 49002)
	s.Preferences = []model.PreferenceSpec{
		{Name: "label", Title: "Label", Kind: model.PreferenceString, String: "first"},
		{Name: "port", Title: "Port", Kind: model.PreferencePort, Table: "udp.port", Uint: 49003},
	}
	var first model.Preferences
	calls := 0
	s.Dissect = func(p model.Packet) (model.Result, error) {
		calls++
		if calls == 1 {
			first = p.Preferences
		}
		return model.Result{Accepted: true, Consumed: 1, Info: p.Preferences.String("label")}, nil
	}
	s.Heuristics[0].Match = func(p model.Packet) (bool, error) {
		return p.Preferences.Uint("port") == 49004, nil
	}
	var r registry
	if err := r.register(s); err != nil {
		t.Fatal(err)
	}
	s.Preferences[0].String = "mutated after registration"
	frozen, err := r.freeze()
	if err != nil {
		t.Fatal(err)
	}
	frozen[0].Preferences[0].Kind = model.PreferenceUint
	check := func(label string, count int) {
		t.Helper()
		got, err := r.dispatch(0, packet(), true)
		if err != nil || got.Info != label || calls != count {
			t.Fatalf("got %q in %d calls (%v); want %q in %d", got.Info, calls, err, label, count)
		}
	}
	check("first", 1)
	values := []model.PreferenceValue{{String: "second"}, {Uint: 49003}}
	if !r.applyPreferences(0, values) {
		t.Fatal("valid preference update rejected")
	}
	check("second", 2)
	if !r.applyPreferences(0, values) {
		t.Fatal("replaying a handoff failed")
	}
	check("second", 2)
	values[1].Uint = 49004
	if !r.applyPreferences(0, values) {
		t.Fatal("changing just the port failed")
	}
	check("second", 3)
	values[0].String, values[1].Uint = "bad", 65536
	if r.applyPreferences(0, values) || r.applyPreferences(0, values[:1]) || r.applyPreferences(1, values) {
		t.Fatal("accepted invalid settings")
	}
	check("second", 3)
	r.reset()
	check("second", 4)
	if ok, err := r.match(0, 0, packet()); err != nil || !ok {
		t.Fatalf("changed port not visible to heuristic after reset: %v %v", ok, err)
	}
	if first.String("label") != "first" || first.Uint("port") != 49003 {
		t.Fatal("a previously delivered snapshot changed")
	}
}

func TestPreferencesResetStateOnChange(t *testing.T) {
	s := spec("settings", 49002)
	s.Stateful = true
	s.Preferences = []model.PreferenceSpec{{Name: "label", Title: "Label", Kind: model.PreferenceString}}
	s.Dissect = countState
	r := frozen(t, s)
	check := func(want string) {
		t.Helper()
		got, err := r.dispatch(0, packet(), true)
		if err != nil || got.Info != want {
			t.Fatalf("state after handoff: %+v, %v; want %s", got, err, want)
		}
	}
	check("[1 1 1]:false:")
	for _, want := range []string{"[1 1 1]:false:", "[1 1 1]:true:1"} {
		if !r.applyPreferences(0, []model.PreferenceValue{{String: "changed"}}) {
			t.Fatal("valid preference update rejected")
		}
		check(want)
	}
}

func TestPreferencesBindingConflicts(t *testing.T) {
	s := spec("setting", 49002)
	s.Preferences = []model.PreferenceSpec{{Name: "port", Title: "Port", Kind: model.PreferencePort, Table: "udp.port", Uint: 49002}}
	var r registry
	if r.register(s) == nil {
		t.Fatal("accepted static and configurable bindings for one selector")
	}
	s.Preferences[0].Uint = 49003
	if err := r.register(s); err != nil {
		t.Fatal(err)
	}
	if r.register(spec("other", 49003)) == nil {
		t.Fatal("accepted conflicting default port in another protocol")
	}
}
