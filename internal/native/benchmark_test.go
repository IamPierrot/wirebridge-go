//go:build wbbench

package native

import (
	"fmt"
	"sync"
	"testing"

	"github.com/IamPierrot/wirebridge-go/internal/model"
	"github.com/IamPierrot/wirebridge-go/internal/registry"
)

var registerMMT = sync.OnceValue(func() error {
	err := registry.Register(model.ProtocolSpec{
		Name: "MMT Protocol", ShortName: "MMT", Filter: "mmt",
		Fields: []model.FieldSpec{
			{ID: 1, Name: "Type", Filter: "mmt.type", Type: model.FieldUint8, Display: model.DisplayHex},
			{ID: 2, Name: "Connection ID", Filter: "mmt.conn_id", Type: model.FieldUint32, Display: model.DisplayHex, Encoding: model.EncodingBigEndian},
			{ID: 3, Name: "Packet Number", Filter: "mmt.pkt_num", Type: model.FieldUint64, Display: model.DisplayDecimal, Encoding: model.EncodingBigEndian},
		},
		Bindings: []model.Binding{{Table: "udp.port", Kind: model.BindingUint, Uint: 9000}},
		Dissect: func(p model.Packet) (model.Result, error) {
			if len(p.Data) < 13 {
				return model.Result{}, nil
			}
			return model.Result{
				Accepted: true, Consumed: len(p.Data), Protocol: "MMT",
				Info: fmt.Sprintf("Type: %d", p.Data[0]),
				Fields: []model.ResultField{
					{ID: 1, Offset: 0, Length: 1},
					{ID: 2, Offset: 1, Length: 4},
					{ID: 3, Offset: 5, Length: 8},
				},
			}, nil
		},
	})
	if err != nil {
		return err
	}
	if !prepareMMT() {
		return fmt.Errorf("registration or MMT batch comparison failed")
	}
	return nil
})

func BenchmarkMMT(b *testing.B) {
	if err := registerMMT(); err != nil {
		b.Fatal(err)
	}
	for _, impl := range []string{"C", "Go"} {
		b.Run(impl, func(b *testing.B) {
			b.SetBytes(13)
			if !runMMT(b.N, impl == "Go") {
				b.Fatal("invalid MMT batch")
			}
			b.StopTimer()
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "packets/s")
		})
	}
}
