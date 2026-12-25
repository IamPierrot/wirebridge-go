package native

/*
#include <wirebridge/bridge.h>
*/
import "C"

import (
	"unsafe"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

// Pack the validated names and keys into one zero-filled C allocation. The
// batch owns both allocations even if a child throws during dissection.
func queueCalls(out *C.wb_result, calls []model.ChildCall) {
	n := 0
	for _, c := range calls {
		n += len(c.Handle) + len(c.Binding.Table) + 1
		if c.Binding.Kind == model.BindingString {
			n += len(c.Binding.String) + 1
		}
	}
	out.calls = allocate[C.wb_call](len(calls))
	out.call_count = C.uint32_t(len(calls))
	out.call_text = allocate[C.char](n)
	text := unsafe.Slice((*byte)(unsafe.Pointer(out.call_text)), n)
	put := func(s string) *C.char {
		if s == "" {
			return nil
		}
		p := (*C.char)(unsafe.Pointer(&text[0]))
		copy(text, s)
		text = text[len(s)+1:]
		return p
	}
	dst := unsafe.Slice(out.calls, len(calls))
	for i, c := range calls {
		b := c.Binding
		dst[i] = C.wb_call{handle: put(c.Handle), offset: C.uint32_t(c.Offset), length: C.uint32_t(c.Length),
			binding: C.wb_binding{table: put(b.Table), key: put(b.String), number: C.uint32_t(b.Uint), kind: C.uint8_t(b.Kind)}}
	}
}
