package cache

import (
	"strings"
	"testing"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

func TestChildCache(t *testing.T) {
	c := New(model.CachePolicy{Enabled: true, MaxEntries: 2, MaxBytes: 4096})
	calls := 0
	key := "application/x-child"
	decode := func(model.Packet) (model.Result, error) {
		calls++
		return model.Result{Accepted: true, Consumed: 2, Calls: []model.ChildCall{{Length: 2,
			Binding: model.Binding{Table: "media_type", Kind: model.BindingString, String: key}}}}, nil
	}
	for range 3 {
		r, err := c.Dissect(packet(1), decode)
		if err != nil || calls != 1 || r.Calls[0].Binding.String != key {
			t.Fatalf("cached call aliased: %+v %v (%d decodes)", r, err, calls)
		}
		r.Calls[0].Binding.String = "changed"
	}
	key = strings.Repeat("a", model.MaxString)
	for range 2 {
		c.Dissect(packet(2), decode)
	}
	if calls != 3 {
		t.Fatal("cached selector exceeding byte limit")
	}
}
