package native

/*
#include <wirebridge/bridge.h>
*/
import "C"

import (
	"errors"
	"unsafe"

	"github.com/IamPierrot/wirebridge-go/internal/model"
	"github.com/IamPierrot/wirebridge-go/internal/registry"
)

func guard(status *C.int) {
	if recover() != nil {
		*status = C.WB_FAILURE
	}
}

//export wbGoFreeze
func wbGoFreeze(out *C.wb_registry) (status C.int) {
	defer guard(&status)
	specs, err := registry.Freeze()
	if err != nil {
		return C.WB_FAILURE
	}
	snapshot(out, specs)
	return C.WB_OK
}

//export wbGoReset
func wbGoReset() (status C.int) {
	defer guard(&status)
	registry.Reset()
	return C.WB_OK
}

//export wbGoDispatch
func wbGoDispatch(protocol C.uint32_t, heuristic C.int32_t, in *C.wb_packet, out *C.wb_result) (status C.int) {
	defer guard(&status)
	id := int(protocol)
	if id >= len(slots) || in.captured > C.WB_MAX_PAYLOAD || in.layer_count > C.WB_MAX_LAYERS || (in.captured > 0 && in.data == nil) {
		return C.WB_INVALID
	}
	p := model.Packet{
		Number: uint32(in.number), CapturedLength: int(in.captured), ReportedLength: int(in.reported),
		Src: C.GoString(in.src), Dst: C.GoString(in.dst), HasPorts: bool(in.has_ports),
		SrcPort: uint32(in.src_port), DstPort: uint32(in.dst_port), Visited: bool(in.visited),
		BufferOffset: int(in.buffer_offset), Selector: uint32(in.selector), StringSelector: C.GoString(in.string_selector),
		ConversationID: uint32(in.conversation_id), ProtocolLayer: uint8(in.protocol_layer),
		Layers: make([]string, int(in.layer_count)), Data: C.GoBytes(unsafe.Pointer(in.data), C.int(in.captured)),
		CanDesegment: bool(in.can_desegment),
	}
	for i := range p.Layers {
		p.Layers[i] = C.GoString(in.layers[i])
	}
	var result model.Result
	var err error
	if heuristic >= 0 {
		var matched bool
		matched, err = registry.Match(id, int(heuristic), p)
		if err == nil && !matched {
			return C.WB_REJECT
		}
		if err == nil {
			result, err = registry.DispatchUncached(id, p)
		}
	} else {
		result, err = registry.Dispatch(id, p)
	}
	switch {
	case errors.Is(err, registry.ErrCallback):
		return C.WB_CALLBACK
	case errors.Is(err, registry.ErrPacket), errors.Is(err, registry.ErrResult):
		return C.WB_INVALID
	case err != nil:
		return C.WB_FAILURE
	case !result.Accepted:
		return C.WB_REJECT
	}
	batch(out, id, result)
	return C.WB_OK
}
