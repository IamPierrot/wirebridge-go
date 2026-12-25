// Package native links Wireshark's in-process EPAN plugin into the consumer.
package native

/*
#cgo pkg-config: wirebridge
#cgo CFLAGS: -std=gnu23 -fvisibility=hidden
#include <stdlib.h>
#include <wirebridge/go_adapter.h>
*/
import "C"

import (
	"maps"
	"slices"
	"unsafe"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

// Built during registration, then immutable for the lifetime of the plugin.
var slots []map[model.FieldID]uint32

func allocate[T any](n int) *T {
	if n == 0 {
		return nil
	}
	var element T
	p := C.calloc(C.size_t(n), C.size_t(unsafe.Sizeof(element)))
	if p == nil {
		panic("wirebridge: native allocation failed")
	}
	return (*T)(p)
}

func snapshot(out *C.wb_registry, specs []model.ProtocolSpec) {
	out.version = C.WB_ABI_VERSION
	out.protocols = allocate[C.wb_protocol](len(specs))
	out.count = C.uint32_t(len(specs))
	slots = make([]map[model.FieldID]uint32, len(specs))
	protocols := unsafe.Slice(out.protocols, len(specs))
	for i, spec := range specs {
		p := &protocols[i]
		p.name = C.CString(spec.Name)
		p.short_name = C.CString(spec.ShortName)
		p.filter = C.CString(spec.Filter)
		p.stateful = C.bool(spec.Stateful)
		snapshotPreferences(p, spec.Preferences)
		p.fields = allocate[C.wb_field](len(spec.Fields))
		p.field_count = C.uint32_t(len(spec.Fields))
		fields := unsafe.Slice(p.fields, len(spec.Fields))
		slots[i] = make(map[model.FieldID]uint32, len(fields))
		for j, f := range spec.Fields {
			slots[i][f.ID] = uint32(j)
			fields[j] = C.wb_field{id: C.uint32_t(f.ID), name: C.CString(f.Name), filter: C.CString(f.Filter),
				blurb: C.CString(f.Blurb), kind: C.uint16_t(f.Type), display: C.uint8_t(f.Display), encoding: C.uint8_t(f.Encoding),
				bitmask: C.uint64_t(f.Bitmask), group: C.uint8_t(f.Group), severity: C.uint8_t(f.Severity)}
			if len(f.Values) != 0 {
				fields[j].values = allocate[C.wb_label](len(f.Values))
				fields[j].value_count = C.uint32_t(len(f.Values))
				labels := unsafe.Slice(fields[j].values, len(f.Values))
				for k, n := range slices.Sorted(maps.Keys(f.Values)) {
					labels[k] = C.wb_label{number: C.uint64_t(n), label: C.CString(f.Values[n])}
				}
			}
		}
		p.bindings = allocate[C.wb_binding](len(spec.Bindings))
		p.binding_count = C.uint32_t(len(spec.Bindings))
		bindings := unsafe.Slice(p.bindings, len(spec.Bindings))
		for j, b := range spec.Bindings {
			bindings[j] = C.wb_binding{table: C.CString(b.Table), key: C.CString(b.String), number: C.uint32_t(b.Uint), kind: C.uint8_t(b.Kind)}
		}
		p.tables = allocate[C.wb_table](len(spec.Tables))
		p.table_count = C.uint32_t(len(spec.Tables))
		tables := unsafe.Slice(p.tables, len(spec.Tables))
		for j, t := range spec.Tables {
			tables[j] = C.wb_table{table: C.CString(t.Table), name: C.CString(t.Name), kind: C.uint8_t(t.Kind)}
		}
		p.heuristics = allocate[C.wb_heuristic](len(spec.Heuristics))
		p.heuristic_count = C.uint32_t(len(spec.Heuristics))
		heuristics := unsafe.Slice(p.heuristics, len(spec.Heuristics))
		for j, h := range spec.Heuristics {
			heuristics[j] = C.wb_heuristic{parent: C.CString(h.Parent), name: C.CString(h.Name), enabled: C.bool(h.Enabled)}
		}
	}
}

type batchSize struct {
	items, bytes int
}

func needsValue(f *model.ResultField) bool {
	return f.Value != (model.Value{}) || f.Generated || f.BitLength != 0
}

func (s *batchSize) count(fields []model.ResultField) {
	s.items += len(fields)
	for i := range fields {
		f := &fields[i]
		if needsValue(f) {
			s.bytes += len(model.ValueData(f.Value)) + 1
		}
		if len(f.Children) != 0 {
			s.count(f.Children)
		}
	}
}

type batchWriter struct {
	items  []C.wb_item
	values []C.wb_value
	data   []byte
	ids    map[model.FieldID]uint32
}

// The registry has already checked membership, depth, bounds and total count.
func (w *batchWriter) flatten(fields []model.ResultField, depth C.uint32_t) {
	for i := range fields {
		f := &fields[i]
		w.items[0] = C.wb_item{slot: C.uint32_t(w.ids[f.ID]), offset: C.uint32_t(f.Offset), length: C.uint32_t(f.Length), depth: depth}
		w.items = w.items[1:]
		if w.values != nil {
			if needsValue(f) {
				kind, number, nanos := model.ValueParts(f.Value)
				n := copy(w.data, model.ValueData(f.Value))
				w.values[0] = C.wb_value{kind: C.uint16_t(kind), number: C.uint64_t(number), nanos: C.uint32_t(nanos),
					generated: C.bool(f.Generated), bit_offset: C.uint8_t(f.BitOffset), bit_length: C.uint8_t(f.BitLength),
					data: (*C.char)(unsafe.Pointer(&w.data[0])), size: C.uint32_t(n)}
				w.data = w.data[n+1:] // calloc supplies the terminator.
			}
			w.values = w.values[1:]
		}
		if len(f.Children) > 0 {
			w.flatten(f.Children, depth+1)
		}
	}
}

func batch(out *C.wb_result, id int, result model.Result) {
	out.consumed = C.uint32_t(result.Consumed)
	out.desegment_offset = C.uint32_t(result.DesegmentOffset)
	out.desegment_length = C.int32_t(result.DesegmentLength)
	if result.DesegmentLength == 0 || result.DesegmentOffset != 0 {
		out.protocol = C.CString(result.Protocol)
		if result.Info != "" {
			out.info = C.CString(result.Info)
		}
	}
	var s batchSize
	s.count(result.Fields)
	out.fields = allocate[C.wb_item](s.items)
	out.count = C.uint32_t(s.items)
	w := batchWriter{items: unsafe.Slice(out.fields, s.items), ids: slots[id]}
	if s.bytes != 0 {
		header := s.items * C.sizeof_wb_value
		p := allocate[byte](header + s.bytes)
		out.values = (*C.wb_value)(unsafe.Pointer(p))
		w.values = unsafe.Slice(out.values, s.items)
		w.data = unsafe.Slice(p, header+s.bytes)[header:]
	}
	w.flatten(result.Fields, 1)
	if len(result.Calls) != 0 {
		queueCalls(out, result.Calls)
	}
}
