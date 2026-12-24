package registry

import (
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

func countState(p model.Packet) (model.Result, error) {
	var counts [3]int
	for _, scope := range []model.StateScope{model.CaptureScope, model.ConversationScope, model.FrameScope} {
		v, _ := p.State.Get(scope, "n")
		n, _ := strconv.Atoi(v)
		counts[scope] = n + 1
		if err := p.State.Set(scope, "n", strconv.Itoa(n+1)); err != nil {
			return model.Result{}, err
		}
	}
	saved, _ := p.State.SavedFrame("n")
	return model.Result{Accepted: true, Consumed: 1, Info: fmt.Sprintf("%v:%t:%s", counts, p.State.Replay(), saved)}, nil
}

func TestStateRedissection(t *testing.T) {
	a, b := cachedSpec("aa", 1), spec("bb", 2)
	a.Stateful, b.Stateful = true, true
	a.Dissect, b.Dissect = countState, countState
	a.Heuristics[0].Match = func(p model.Packet) (bool, error) { return p.State == nil, nil }
	r := frozen(t, a, b)
	first := packet()
	if ok, err := r.match(0, 0, first); !ok || err != nil {
		t.Fatalf("heuristic received mutable state: %v", err)
	}
	check := func(id int, p model.Packet, cached bool, want string) {
		t.Helper()
		out, err := r.dispatch(id, p, cached)
		if err != nil || out.Info != want {
			t.Fatalf("got %q, %v; want %q", out.Info, err, want)
		}
	}
	check(0, first, true, "[1 1 1]:false:")
	check(0, first, true, "[1 1 1]:true:1") // even without Visited; not a cache hit
	check(1, first, true, "[1 1 1]:false:")
	p := first
	p.BufferOffset++
	check(0, p, false, "[2 2 2]:false:")
	p.ProtocolLayer++
	check(0, p, true, "[3 3 3]:false:")
	p.StringSelector = "second"
	check(0, p, true, "[4 4 4]:false:")
	p.BufferOffset = -1
	check(0, p, true, "[5 5 5]:false:")
	p.Data = []byte{43}
	check(0, p, true, "[6 6 6]:false:")
	p.Number, p.ConversationID, p.Visited = 8, 1, true
	check(0, p, true, "[7 1 1]:false:") // first encountered during a later pass
	p.Number, p.ConversationID = 2, 0
	check(0, p, true, "[8 7 1]:false:")
	first.Visited = true
	check(0, first, false, "[1 1 1]:true:1") // later frame writes cannot leak back
	r.reset()
	check(0, first, true, "[1 1 1]:false:")
	first.Number = 0
	if _, err := r.dispatch(0, first, true); !errors.Is(err, ErrPacket) {
		t.Fatalf("missing frame identity: %v", err)
	}
}

func TestStateIncompleteTCP(t *testing.T) {
	s := spec("stream", 1)
	s.Stateful = true
	s.Dissect = func(p model.Packet) (model.Result, error) {
		out, err := countState(p)
		if p.Number == 1 {
			out.DesegmentLength = 1
		}
		return out, err
	}
	r := frozen(t, s)
	p := packet()
	p.Number, p.CanDesegment = 1, true
	if out, err := r.dispatch(0, p, true); err != nil || out.DesegmentLength != 1 {
		t.Fatalf("request: %+v, %v", out, err)
	}
	p.Number++
	if out, err := r.dispatch(0, p, true); err != nil || out.Info != "[1 1 1]:false:" {
		t.Fatalf("partial PDU committed state: %+v, %v", out, err)
	}
}

func TestStateRollback(t *testing.T) {
	s := spec("rollback", 1)
	s.Stateful = true
	s.Dissect = func(p model.Packet) (model.Result, error) {
		out, err := countState(p)
		switch p.Number {
		case 1:
			return model.Result{}, nil
		case 2:
			panic("broken parser")
		case 3:
			return out, errors.New("broken parser")
		case 4:
			out.Consumed++
		}
		return out, err
	}
	r := frozen(t, s)
	p := packet()
	for i, want := range []error{nil, ErrCallback, ErrCallback, ErrResult} {
		p.Number = uint32(i + 1)
		if out, err := r.dispatch(0, p, true); out.Accepted || !errors.Is(err, want) {
			t.Fatalf("frame %d: %+v, %v", p.Number, out, err)
		}
	}
	p.Number++
	if out, err := r.dispatch(0, p, true); err != nil || out.Info != "[1 1 1]:false:" {
		t.Fatalf("failed invocation changed state: %+v, %v", out, err)
	}
}

func TestStateConcurrentCommits(t *testing.T) {
	s := spec("counter", 1)
	s.Stateful, s.Dissect = true, countState
	r := frozen(t, s)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			p := packet()
			p.Number = uint32(i%16 + 1)
			if out, err := r.dispatch(0, p, true); err != nil || !out.Accepted {
				t.Errorf("dispatch: %+v, %v", out, err)
			}
		})
	}
	wg.Wait()
	p := packet()
	p.Number = 17
	if out, err := r.dispatch(0, p, true); err != nil || out.Info != "[17 17 1]:false:" {
		t.Fatalf("duplicate commit or lost increment: %+v, %v", out, err)
	}
}

func TestStateResetDuringCallback(t *testing.T) {
	var r *registry
	s := spec("generation", 1)
	s.Stateful = true
	s.Dissect = func(p model.Packet) (model.Result, error) {
		out, err := countState(p)
		if p.Number == 1 {
			r.reset()
		}
		return out, err
	}
	r = frozen(t, s)
	p := packet()
	for _, n := range []uint32{1, 2} {
		p.Number = n
		if out, err := r.dispatch(0, p, true); err != nil || out.Info != "[1 1 1]:false:" {
			t.Fatalf("frame %d: stale generation: %+v, %v", n, out, err)
		}
	}
}
