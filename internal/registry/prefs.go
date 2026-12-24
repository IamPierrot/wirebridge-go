package registry

import (
	"iter"
	"slices"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

// Configurable ports share the static binding namespace at registration.
func selectors(s *model.ProtocolSpec) iter.Seq[model.Binding] {
	return func(yield func(model.Binding) bool) {
		for _, b := range s.Bindings {
			if !yield(b) {
				return
			}
		}
		for _, pref := range s.Preferences {
			if pref.Kind == model.PreferencePort && pref.Uint != 0 && !yield(model.Binding{Table: pref.Table, Uint: pref.Uint}) {
				return
			}
		}
	}
}

func ApplyPreferences(id int, values []model.PreferenceValue) bool {
	return plugins.applyPreferences(id, values)
}

// Publish the snapshot and its fresh cache together. In-flight callbacks keep
// their old generation and cannot repopulate this one with stale results.
func (r *registry) applyPreferences(id int, values []model.PreferenceValue) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.active.Load()
	if b == nil || id < 0 || id >= len(*b) {
		return false
	}
	p := &(*b)[id]
	if len(values) != len(p.spec.Preferences) {
		return false
	}
	changed := false
	for i, s := range p.spec.Preferences {
		if !values[i].ValidFor(s) {
			return false
		}
		changed = changed || !values[i].Matches(p.prefs, s.Name)
	}
	if changed {
		next := slices.Clone(*b)
		next[id].prefs = model.NewPreferences(p.spec.Preferences, values)
		next[id].newGeneration()
		r.active.Store(&next)
	}
	return true
}
