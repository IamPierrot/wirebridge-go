package cache

import (
	"strings"
	"testing"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

func TestExtendedFieldBudget(t *testing.T) {
	c := New(model.CachePolicy{Enabled: true, MaxEntries: 2, MaxBytes: 2048})
	v := model.NewValue(model.FieldString, 0, 0, strings.Repeat("z", 2048))
	calls := 0
	decode := func(model.Packet) (model.Result, error) {
		calls++
		return model.Result{Accepted: true, Consumed: 1, Fields: []model.ResultField{{Children: []model.ResultField{{Value: v}}}}}, nil
	}
	for range 2 {
		if _, err := c.Dissect(packet(1), decode); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatal("cache ignored explicit value bytes in a nested field")
	}
}
