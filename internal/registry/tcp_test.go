package registry

import (
	"errors"
	"math"
	"testing"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

func TestTCPDecodeAsBindings(t *testing.T) {
	choice := model.Binding{Table: "tcp.port", Kind: model.BindingDecodeAs}
	a, b := spec("first", 1), spec("second", 2)
	a.Bindings = []model.Binding{choice, {Table: "tcp.port", Uint: 8000}}
	b.Bindings = []model.Binding{choice}
	frozen(t, a, b)
	b.Bindings = append(b.Bindings, choice)
	if err := new(registry).register(b); !errors.Is(err, ErrRegistry) {
		t.Fatalf("duplicate Decode As choice: %v", err)
	}
}

func TestTCPRequests(t *testing.T) {
	p := model.Packet{CapturedLength: 4, ReportedLength: 4, Data: []byte{0, 1, 'a', 0}, CanDesegment: true}
	for _, tc := range []struct {
		name                     string
		consumed, offset, length int
		fields                   []model.ResultField
		valid                    bool
	}{
		{name: "exact", consumed: 4, length: 1, valid: true},
		{name: "more", consumed: 4, offset: 3, length: model.DesegmentOneMoreSegment,
			fields: []model.ResultField{{ID: 1, Offset: 2, Length: 1}}, valid: true},
		{name: "limit", consumed: 4, offset: 3, length: model.MaxPayload - 1, valid: true},
		{name: "too large", consumed: 4, offset: 3, length: model.MaxPayload},
		{name: "length overflow", consumed: 4, length: math.MaxInt},
		{name: "negative", consumed: 4, length: -2},
		{name: "offset overflow", consumed: 4, offset: math.MaxInt, length: 1},
		{name: "before buffer", consumed: 4, offset: -1, length: 1},
		{name: "missing tail", consumed: 4, offset: 4, length: 1},
		{name: "missing length", consumed: 4, offset: 3},
		{name: "short consumption", consumed: 3, offset: 3, length: 1},
		{name: "incomplete field", consumed: 4, offset: 3, length: 1,
			fields: []model.ResultField{{ID: 1, Offset: 3, Length: 1}}},
		{name: "no complete PDU", consumed: 4, length: 1, fields: []model.ResultField{{ID: 1, Length: 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := spec("tcpdemo", 1)
			s.Dissect = func(model.Packet) (model.Result, error) {
				return model.Result{Accepted: true, Consumed: tc.consumed, DesegmentOffset: tc.offset,
					DesegmentLength: tc.length, Fields: tc.fields}, nil
			}
			_, err := frozen(t, s).dispatch(0, p, true)
			if tc.valid && err != nil || !tc.valid && !errors.Is(err, ErrResult) {
				t.Fatalf("valid=%v: %v", tc.valid, err)
			}
		})
	}
}

func TestTCPRequestCache(t *testing.T) {
	s := spec("tcpdemo", 1)
	s.Cache = model.CachePolicy{Enabled: true, MaxEntries: 2, MaxBytes: 4096}
	s.Dissect = func(p model.Packet) (model.Result, error) {
		return model.Result{Accepted: true, Consumed: len(p.Data), DesegmentLength: 1}, nil
	}
	r, p := frozen(t, s), packet()
	p.CanDesegment = true
	if _, err := r.dispatch(0, p, true); err != nil {
		t.Fatal(err)
	}
	p.ReportedLength++
	if _, err := r.dispatch(0, p, true); !errors.Is(err, ErrPacket) {
		t.Fatalf("desegmentation on a truncated packet: %v", err)
	}
	p.ReportedLength--
	p.CanDesegment = false
	if _, err := r.dispatch(0, p, true); !errors.Is(err, ErrResult) {
		t.Fatalf("replayed a request when desegmentation unavailable: %v", err)
	}
}
