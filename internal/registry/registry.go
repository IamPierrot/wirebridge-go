// Package registry owns startup descriptors and the published callback table.
package registry

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/IamPierrot/wirebridge-go/internal/cache"
	"github.com/IamPierrot/wirebridge-go/internal/model"
)

var (
	ErrRegistry = errors.New("invalid registry operation")
	ErrPacket   = errors.New("invalid packet")
	ErrCallback = errors.New("callback failed")
	ErrResult   = errors.New("invalid dissection result")
)

type protocol struct {
	spec   model.ProtocolSpec
	fields model.Fields
	cache  *cache.Cache
	state  *model.CaptureState
	prefs  model.Preferences
}

type bundle []protocol

type registry struct {
	mu      sync.Mutex
	closed  bool
	pending bundle
	active  atomic.Pointer[bundle]
}

var plugins registry

func Register(s model.ProtocolSpec) error { return plugins.register(s) }

func Freeze() ([]model.ProtocolSpec, error) { return plugins.freeze() }

// Reset swaps the cache and state generation. In-flight callbacks may finish but
// can only insert into their old generation, never into the new capture.
func Reset() { plugins.reset() }

func cloneSpec(s model.ProtocolSpec) model.ProtocolSpec {
	s.Fields = slices.Clone(s.Fields)
	for i := range s.Fields {
		s.Fields[i].Values = maps.Clone(s.Fields[i].Values)
	}
	s.Bindings = slices.Clone(s.Bindings)
	s.Tables = slices.Clone(s.Tables)
	s.Heuristics = slices.Clone(s.Heuristics)
	s.Preferences = slices.Clone(s.Preferences)
	return s
}

func (r *registry) register(s model.ProtocolSpec) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return fmt.Errorf("%w: registration is frozen", ErrRegistry)
	}
	if len(r.pending) == model.MaxProtocols {
		return fmt.Errorf("%w: protocol limit exceeded", ErrRegistry)
	}
	fields, err := model.ValidateSpec(s)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRegistry, err)
	}
	if err := r.pending.checkConflicts(s); err != nil {
		return fmt.Errorf("%w: %w", ErrRegistry, err)
	}
	r.pending = append(r.pending, protocol{spec: cloneSpec(s), fields: fields})
	return nil
}

// Build temporary indexes for the candidate only. Failed registration never
// reserves part of a name or selector namespace.
func (b bundle) checkConflicts(s model.ProtocolSpec) error {
	filters := map[string]bool{s.Filter: true}
	for _, f := range s.Fields {
		if filters[f.Filter] {
			return fmt.Errorf("duplicate filter %q", f.Filter)
		}
		filters[f.Filter] = true
	}
	heuristics := make(map[string]bool, len(s.Heuristics))
	for _, h := range s.Heuristics {
		if heuristics[h.Name] {
			return fmt.Errorf("duplicate heuristic name %q", h.Name)
		}
		heuristics[h.Name] = true
	}
	bindings := make(map[model.Binding]bool, len(s.Bindings))
	tables := make(map[string]model.BindingKind)
	declared := make(map[string]bool, len(s.Tables))
	for _, t := range s.Tables {
		if declared[t.Table] {
			return fmt.Errorf("duplicate table %q", t.Table)
		}
		declared[t.Table] = true
		tables[t.Table] = t.Kind
	}
	conflicts := func(v model.Binding) bool {
		kind, ok := tables[v.Table]
		return bindings[v] || v.Kind != model.BindingDecodeAs && ok && kind != v.Kind
	}
	for v := range selectors(&s) {
		if conflicts(v) {
			return fmt.Errorf("conflicting binding in %q", v.Table)
		}
		bindings[v] = true
		if v.Kind != model.BindingDecodeAs {
			tables[v.Table] = v.Kind
		}
	}
	count := len(s.Heuristics)
	tableCount := len(s.Tables)
	for i := range b {
		prior := &b[i].spec
		if s.Name == prior.Name || s.ShortName == prior.ShortName || filters[prior.Filter] {
			return fmt.Errorf("duplicate protocol name, short name or filter with %q", prior.Filter)
		}
		for _, f := range prior.Fields {
			if filters[f.Filter] {
				return fmt.Errorf("duplicate filter %q", f.Filter)
			}
		}
		tableCount += len(prior.Tables)
		if tableCount > model.MaxTables {
			return errors.New("dissector table limit exceeded")
		}
		for _, t := range prior.Tables {
			if kind, ok := tables[t.Table]; declared[t.Table] || ok && kind != t.Kind {
				return fmt.Errorf("conflicting table %q", t.Table)
			}
		}
		for v := range selectors(prior) {
			if v.Kind != model.BindingDecodeAs && conflicts(v) {
				return fmt.Errorf("conflicting binding in %q", v.Table)
			}
		}
		count += len(prior.Heuristics)
		if count > model.MaxHeuristics {
			return errors.New("heuristic limit exceeded")
		}
		for _, h := range prior.Heuristics {
			if heuristics[h.Name] {
				return fmt.Errorf("duplicate heuristic name %q", h.Name)
			}
		}
	}
	return nil
}

func (r *registry) freeze() ([]model.ProtocolSpec, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		if b := r.active.Load(); b != nil {
			return b.snapshot(), nil
		}
		return nil, fmt.Errorf("%w: startup in progress or failed", ErrRegistry)
	}
	r.closed = true
	b := r.pending
	r.pending = nil
	r.mu.Unlock()

	if len(b) == 0 {
		return nil, fmt.Errorf("%w: no registered protocols", ErrRegistry)
	}
	for i := range b {
		s := &b[i].spec
		if s.Setup != nil {
			if err := setup(s.Setup); err != nil {
				return nil, fmt.Errorf("%s setup: %w", s.Filter, err)
			}
		}
		b[i].newGeneration()
		b[i].prefs = model.NewPreferences(s.Preferences, nil)
	}
	r.active.Store(&b)
	return b.snapshot(), nil
}

func setup(fn func() error) (err error) {
	defer recoverCallback(&err)
	if err = fn(); err != nil {
		return fmt.Errorf("%w: %w", ErrCallback, err)
	}
	return nil
}

func (b bundle) snapshot() []model.ProtocolSpec {
	specs := make([]model.ProtocolSpec, len(b))
	for i := range b {
		specs[i] = cloneSpec(b[i].spec)
	}
	return specs
}

func (p *protocol) newGeneration() {
	if p.spec.Stateful {
		p.state = new(model.CaptureState)
	} else {
		p.cache = cache.New(p.spec.Cache)
	}
}

func (r *registry) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.active.Load()
	if b == nil {
		return
	}
	var next bundle
	for i := range *b {
		if (*b)[i].cache != nil || (*b)[i].state != nil {
			if next == nil {
				next = slices.Clone(*b)
			}
			next[i].newGeneration()
		}
	}
	if next != nil {
		r.active.Store(&next)
	}
}
