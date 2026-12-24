package registry

import (
	"fmt"
	"testing"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

func TestChildTables(t *testing.T) {
	owner := spec("owner", 1)
	owner.Tables = []model.TableSpec{{Table: "owner.child", Name: "Child"}}
	other := spec("other", 2)
	other.Bindings = []model.Binding{{Table: "owner.child", Kind: model.BindingString, String: "wrong"}}
	for _, pair := range [][2]model.ProtocolSpec{{owner, other}, {other, owner}} {
		var r registry
		if err := r.register(pair[0]); err != nil {
			t.Fatal(err)
		}
		if err := r.register(pair[1]); err == nil {
			t.Fatal("accepted mismatched selector type")
		}
	}
	var r registry
	if err := r.register(owner); err != nil {
		t.Fatal(err)
	}
	other.Bindings = []model.Binding{{Table: "owner.child", Uint: 0}}
	other.Tables = owner.Tables
	if err := r.register(other); err == nil {
		t.Fatal("accepted duplicate table")
	}
	other.Tables = nil
	for i := range model.MaxTables {
		other.Tables = append(other.Tables, model.TableSpec{Table: fmt.Sprintf("other.child%d", i), Name: "Other"})
	}
	if err := r.register(other); err == nil {
		t.Fatal("accepted too many tables across the bundle")
	}
	other.Tables = other.Tables[:model.MaxTables-1]
	if err := r.register(other); err != nil {
		t.Fatal(err)
	}
	owner.Tables[0].Name = "changed"
	frozen, err := r.freeze()
	if err != nil || frozen[0].Tables[0].Name != "Child" {
		t.Fatalf("table declaration mutated after registration: %+v, %v", frozen, err)
	}
}
