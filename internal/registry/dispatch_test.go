package registry

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

func TestDispatchClassifiesFailures(t *testing.T) {
	s := spec("ex", 1)
	problem := errors.New("parser error")
	s.Dissect = func(p model.Packet) (model.Result, error) {
		out := model.Result{Accepted: true, Consumed: 1}
		switch p.Number {
		case 1:
			panic("callback")
		case 2:
			return out, problem
		case 3:
			out.Consumed = 2
		case 4:
			out.Fields = []model.ResultField{{ID: 1, Length: 1}, {ID: 99}}
		case 5:
			out.Accepted, out.Info = false, "not for publication"
		}
		return out, nil
	}
	s.Heuristics[0].Match = func(p model.Packet) (bool, error) {
		if p.Number == 1 {
			panic("match")
		}
		return true, problem
	}
	r := frozen(t, s)
	p := packet()
	p.ReportedLength = 100
	for i, want := range []error{ErrCallback, ErrCallback, ErrResult, ErrResult, nil, nil} {
		p.Number = uint32(i + 1)
		out, err := r.dispatch(0, p, true)
		if !errors.Is(err, want) || i == 1 && !errors.Is(err, problem) {
			t.Fatalf("case %d: got %v want %v", i, err, want)
		}
		if i < 5 && (out.Accepted || out.Consumed != 0 || out.Info != "" || out.Fields != nil) {
			t.Fatalf("published unsuccessful result: %+v", out)
		}
		if i == 5 && (!out.Accepted || out.Protocol != "EX" || out.Fields != nil) {
			t.Fatalf("accepted empty field list: %+v", out)
		}
		if i < 2 {
			if ok, err := r.match(0, 0, p); ok || !errors.Is(err, ErrCallback) || i == 1 && !errors.Is(err, problem) {
				t.Errorf("failed predicate accepted: %t %v", ok, err)
			}
		}
	}
	for _, invalid := range []int{-1, 1} {
		if _, err := r.dispatch(invalid, p, true); !errors.Is(err, ErrRegistry) {
			t.Errorf("protocol %d: %v", invalid, err)
		}
		if _, err := r.match(0, invalid, p); !errors.Is(err, ErrRegistry) {
			t.Errorf("heuristic %d: %v", invalid, err)
		}
	}
	p.CapturedLength++
	if _, err := r.dispatch(0, p, true); !errors.Is(err, ErrPacket) {
		t.Fatalf("unsafe snapshot: %v", err)
	}
	if _, err := r.match(0, 0, p); !errors.Is(err, ErrPacket) {
		t.Fatalf("unsafe predicate snapshot: %v", err)
	}
	if _, err := r.dispatch(0, model.Packet{}, true); !errors.Is(err, ErrResult) {
		t.Fatal("accepted consumption on empty buffer")
	}
}

func cachedSpec(filter string, port uint32) model.ProtocolSpec {
	s := spec(filter, port)
	s.Cache = model.CachePolicy{Enabled: true, MaxEntries: 8, MaxBytes: 8192}
	return s
}

func TestDefaultPolicyRunsEveryPass(t *testing.T) {
	s := spec("stateful", 7)
	calls := 0
	s.Dissect = func(p model.Packet) (model.Result, error) {
		calls++
		if len(p.Data) < 2 {
			return model.Result{}, nil
		}
		return model.Result{Accepted: true, Consumed: 2}, nil
	}
	r := frozen(t, s)
	p := packet()
	p.ReportedLength = 2
	for _, input := range []model.Packet{{}, p, p} {
		out, err := r.dispatch(0, input, true)
		if err != nil || out.Accepted || out.Consumed != 0 {
			t.Fatalf("accepted empty or truncated packet: %+v %v", out, err)
		}
	}
	if calls != 3 {
		t.Fatal("default cache skipped a stateful callback")
	}
}

func TestCacheRoutesAndGenerations(t *testing.T) {
	a := cachedSpec("aa", 1)
	b := cachedSpec("bb", 2)
	calls, predicates := 0, 0
	a.Dissect = func(model.Packet) (model.Result, error) {
		calls++
		return model.Result{Accepted: true, Consumed: 1}, nil
	}
	a.Heuristics[0].Match = func(p model.Packet) (bool, error) {
		predicates++
		return len(p.Data) != 0, nil
	}
	r := frozen(t, a, b)
	p := packet()
	check := func(want int, cached bool) {
		t.Helper()
		out, err := r.dispatch(0, p, cached)
		if err != nil || out.Protocol != "AA" || calls != want {
			t.Fatalf("dispatched %d times (want %d): %+v %v", calls, want, out, err)
		}
	}
	check(1, true)
	check(1, true)
	if out, err := r.dispatch(1, p, true); err != nil || out.Protocol != "BB" {
		t.Fatal("cache crossed protocol boundary")
	}
	for range 2 {
		if ok, err := r.match(0, 0, p); !ok || err != nil {
			t.Fatalf("missed match: %t %v", ok, err)
		}
		if ok, err := r.match(0, 0, model.Packet{}); ok || err != nil {
			t.Fatalf("matched empty packet: %t %v", ok, err)
		}
	}
	if predicates != 4 {
		t.Fatal("cached heuristic decision")
	}
	check(2, false)
	check(3, false)
	p.BufferOffset++
	check(4, true)
	p.Data[0]++
	check(5, true)
	p = packet()
	check(5, true)
	p.Visited = true
	check(6, true)
	p = packet()
	r.reset() // Another capture also starts with frame 1.
	check(7, true)
	r.reset() // Same capture, updated configuration.
	check(8, true)
}

func TestReentrantResetCannotRepopulate(t *testing.T) {
	var r *registry
	calls := 0
	s := cachedSpec("outer", 1)
	s.Dissect = func(p model.Packet) (model.Result, error) {
		calls++
		if calls == 1 {
			r.reset()
		}
		return r.dispatch(1, p, true)
	}
	r = frozen(t, s, spec("inner", 2))
	for _, want := range []int{1, 2, 2} {
		out, err := r.dispatch(0, packet(), true)
		if err != nil || out.Protocol != "INNER" || calls != want {
			t.Fatalf("stale decode: %+v, %v, %d calls", out, err, calls)
		}
	}
}

func TestConcurrentDispatchAndReset(t *testing.T) {
	r := frozen(t, cachedSpec("aa", 1), cachedSpec("bb", 2))
	var wg sync.WaitGroup
	for id := range 8 {
		wg.Go(func() {
			p := packet()
			for i := range 100 {
				if id == 0 && i%4 == 0 {
					r.reset()
				}
				p.Number = uint32(i%10 + 1)
				out, err := r.dispatch(id%2, p, true)
				if err != nil || out.Protocol != []string{"AA", "BB"}[id%2] || out.Fields[0].ID != 1 {
					t.Errorf("wrong result %+v %v", out, err)
					return
				}
				out.Fields[0].ID = 0
				if ok, err := r.match(id%2, 0, p); !ok || err != nil {
					t.Errorf("failed match %t %v", ok, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func BenchmarkDispatch(b *testing.B) {
	p := model.Packet{Number: 1, CapturedLength: 13, ReportedLength: 13, HasPorts: true, DstPort: 9000,
		Data: []byte{42, 1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8}}
	s := cachedSpec("mmt", 9000)
	s.Fields = append(s.Fields, model.FieldSpec{ID: 2, Name: "Connection", Filter: "mmt.conn", Type: model.FieldUint32},
		model.FieldSpec{ID: 3, Name: "Packet", Filter: "mmt.packet", Type: model.FieldUint64})
	s.Dissect = func(p model.Packet) (model.Result, error) {
		if len(p.Data) < 13 {
			return model.Result{}, nil
		}
		return model.Result{Accepted: true, Consumed: 13, Info: fmt.Sprintf("Type: %d", p.Data[0]),
			Fields: []model.ResultField{{ID: 1, Length: 1}, {ID: 2, Offset: 1, Length: 4}, {ID: 3, Offset: 5, Length: 8}}}, nil
	}
	for _, cached := range []bool{false, true} {
		s.Cache.Enabled = cached
		r := frozen(b, s)
		b.Run(fmt.Sprintf("cache=%t", cached), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(p.Data)))
			for b.Loop() {
				if out, err := r.dispatch(0, p, true); err != nil || out.Consumed != 13 {
					b.Fatal(err)
				}
			}
		})
	}
}
