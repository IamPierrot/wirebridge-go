package cache

import (
	"errors"
	"testing"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

func packet(n uint32) model.Packet {
	return model.Packet{Number: n, Data: []byte{1, 2}, CapturedLength: 2, ReportedLength: 2,
		Src: "source", Dst: "dest", HasPorts: true, SrcPort: 4000, DstPort: 9000, Layers: []string{"ip", "udp"}}
}

func TestIdentity(t *testing.T) {
	c := New(model.CachePolicy{Enabled: true, MaxEntries: 64, MaxBytes: 1 << 20})
	calls := 0
	decode := func(p model.Packet) (model.Result, error) {
		calls++
		return model.Result{Accepted: true, Consumed: len(p.Data)}, nil
	}
	p := packet(1)
	c.Dissect(p, decode)
	for i, mutate := range []func(*model.Packet){
		func(p *model.Packet) { p.Number++ }, func(p *model.Packet) { p.Data[1]++ },
		func(p *model.Packet) { p.BufferOffset++ }, func(p *model.Packet) { p.Selector++ },
		func(p *model.Packet) { p.StringSelector = "text/plain" }, func(p *model.Packet) { p.Visited = true },
		func(p *model.Packet) { p.ReportedLength++ }, func(p *model.Packet) { p.HasPorts = false },
		func(p *model.Packet) { p.SrcPort++ }, func(p *model.Packet) { p.DstPort++ },
		func(p *model.Packet) { p.Src = "new" }, func(p *model.Packet) { p.Dst = "new" },
		func(p *model.Packet) { p.Layers[1] = "tcp" }, func(p *model.Packet) { p.Layers = []string{"ipu", "dp"} },
		func(p *model.Packet) { p.Data, p.CapturedLength = p.Data[:1], 1 },
	} {
		q := packet(1)
		mutate(&q)
		c.Dissect(q, decode)
		c.Dissect(q, decode)
		c.Dissect(p, decode)
		if calls != i+2 {
			t.Fatalf("variant %d: %d decodes, expected %d", i, calls, i+2)
		}
	}
}

func TestCopiesAndCollisions(t *testing.T) {
	c := New(model.CachePolicy{Enabled: true, MaxEntries: 2, MaxBytes: 4096})
	calls := 0
	decode := func(model.Packet) (model.Result, error) {
		calls++
		return model.Result{Accepted: true, Consumed: 1, Fields: []model.ResultField{{ID: 1, Children: []model.ResultField{{ID: 2}}}}}, nil
	}
	p := packet(1)
	r, _ := c.Dissect(p, decode)
	p.Data[0], p.Layers[0], r.Fields[0].Children[0].ID = 0, "bad", 0
	for range 2 {
		r, err := c.Dissect(packet(1), decode)
		if err != nil || calls != 1 || r.Fields[0].ID != 1 || r.Fields[0].Children[0].ID != 2 {
			t.Fatalf("aliased snapshot or result: %+v %v (%d calls)", r, err, calls)
		}
		r.Fields[0].ID, r.Fields[0].Children[0].ID = 0, 0
	}
	// Force a fingerprint collision to check equality independently of hashing.
	e := c.lru.Front().Value.(*entry)
	if c.lookup(e.key, e.id, p) != nil {
		t.Fatal("different buffer or layers accepted on hash collision")
	}
}

func TestLimitsAndLRU(t *testing.T) {
	calls := 0
	decode := func(model.Packet) (model.Result, error) { calls++; return model.Result{}, nil }
	c := New(model.CachePolicy{Enabled: true, MaxEntries: 2, MaxBytes: 4096})
	for _, n := range []uint32{1, 2, 1, 3, 1, 2} {
		c.Dissect(packet(n), decode)
	}
	if calls != 4 {
		t.Fatalf("expected eviction of frame 2 before frame 1, got %d decodes", calls)
	}
	one := c.bytes / 2
	for _, tc := range []struct{ bytes, calls int }{{one - 1, 4}, {one, 3}, {2 * one, 2}} {
		calls = 0
		c = New(model.CachePolicy{Enabled: true, MaxEntries: 3, MaxBytes: tc.bytes})
		for _, n := range []uint32{1, 1, 2, 1} {
			c.Dissect(packet(n), decode)
		}
		if calls != tc.calls || c.bytes > tc.bytes {
			t.Errorf("byte budget %d: %d calls, %d bytes", tc.bytes, calls, c.bytes)
		}
	}
}

func TestBypassAndError(t *testing.T) {
	c := New(model.CachePolicy{Enabled: true, MaxEntries: 2, MaxBytes: 4096})
	unknown := packet(1)
	unknown.BufferOffset = -1
	for _, p := range []model.Packet{unknown, packet(0), {Number: 1}} {
		calls := 0
		for range 2 {
			c.Dissect(p, func(model.Packet) (model.Result, error) { calls++; return model.Result{}, nil })
		}
		if calls != 2 {
			t.Fatal("cached an unidentified or empty buffer")
		}
	}
	problem := errors.New("parse error")
	for range 2 {
		_, err := c.Dissect(packet(1), func(model.Packet) (model.Result, error) { return model.Result{}, problem })
		if !errors.Is(err, problem) || c.bytes != 0 {
			t.Fatal("cached or lost callback failure")
		}
	}
}
