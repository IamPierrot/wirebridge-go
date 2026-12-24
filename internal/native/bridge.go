// Package native links Wireshark's in-process EPAN plugin into the consumer.
package native

/*
#cgo pkg-config: wireshark
#cgo CFLAGS: -std=gnu23 -fvisibility=hidden
#include <stdlib.h>
#include "bridge.h"
*/
import "C"

import (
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
		p.fields = allocate[C.wb_field](len(spec.Fields))
		p.field_count = C.uint32_t(len(spec.Fields))
		fields := unsafe.Slice(p.fields, len(spec.Fields))
		slots[i] = make(map[model.FieldID]uint32, len(fields))
		for j, f := range spec.Fields {
			slots[i][f.ID] = uint32(j)
			fields[j] = C.wb_field{id: C.uint32_t(f.ID), name: C.CString(f.Name), filter: C.CString(f.Filter),
				blurb: C.CString(f.Blurb), kind: C.uint16_t(f.Type), display: C.uint8_t(f.Display), encoding: C.uint8_t(f.Encoding)}
		}
		p.bindings = allocate[C.wb_binding](len(spec.Bindings))
		p.binding_count = C.uint32_t(len(spec.Bindings))
		bindings := unsafe.Slice(p.bindings, len(spec.Bindings))
		for j, b := range spec.Bindings {
			bindings[j] = C.wb_binding{table: C.CString(b.Table), key: C.CString(b.String), number: C.uint32_t(b.Uint), kind: C.uint8_t(b.Kind)}
		}
		p.heuristics = allocate[C.wb_heuristic](len(spec.Heuristics))
		p.heuristic_count = C.uint32_t(len(spec.Heuristics))
		heuristics := unsafe.Slice(p.heuristics, len(spec.Heuristics))
		for j, h := range spec.Heuristics {
			heuristics[j] = C.wb_heuristic{parent: C.CString(h.Parent), name: C.CString(h.Name), enabled: C.bool(h.Enabled)}
		}
	}
}

func itemCount(fields []model.ResultField) int {
	n := len(fields)
	for i := range fields {
		if children := fields[i].Children; len(children) != 0 {
			n += itemCount(children)
		}
	}
	return n
}

// The registry has already checked membership, depth, bounds and total count.
func flatten(dst []C.wb_item, fields []model.ResultField, ids map[model.FieldID]uint32, depth C.uint32_t) []C.wb_item {
	for _, f := range fields {
		dst[0] = C.wb_item{slot: C.uint32_t(ids[f.ID]), offset: C.uint32_t(f.Offset), length: C.uint32_t(f.Length), depth: depth}
		dst = dst[1:]
		if len(f.Children) > 0 {
			dst = flatten(dst, f.Children, ids, depth+1)
		}
	}
	return dst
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
	n := itemCount(result.Fields)
	out.fields = allocate[C.wb_item](n)
	out.count = C.uint32_t(n)
	flatten(unsafe.Slice(out.fields, n), result.Fields, slots[id], 1)
}
