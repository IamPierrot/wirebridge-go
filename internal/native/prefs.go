package native

/*
#include <wirebridge/bridge.h>
*/
import "C"

import (
	"unsafe"

	"github.com/IamPierrot/wirebridge-go/internal/model"
	"github.com/IamPierrot/wirebridge-go/internal/registry"
)

func snapshotPreferences(p *C.wb_protocol, specs []model.PreferenceSpec) {
	p.preference_count = C.uint32_t(len(specs))
	p.preferences = allocate[C.wb_preference](len(specs))
	prefs := unsafe.Slice(p.preferences, len(specs))
	for i, s := range specs {
		pref := &prefs[i]
		pref.name = C.CString(s.Name)
		pref.title = C.CString(s.Title)
		pref.description = C.CString(s.Description)
		pref.kind = C.uint8_t(s.Kind)
		pref.enabled = C.bool(s.Bool)
		pref.number = C.uint32_t(s.Uint)
		switch s.Kind {
		case model.PreferencePort:
			pref.table = C.CString(s.Table)
		case model.PreferenceString:
			pref.text = C.CString(s.String)
		}
	}
}

//export wbGoPreferences
func wbGoPreferences(protocol, count C.uint32_t, in *C.wb_preference) (status C.int) {
	defer guard(&status)
	if count > C.WB_MAX_PREFERENCES || in == nil {
		return C.WB_INVALID
	}
	values := make([]model.PreferenceValue, int(count))
	for i, pref := range unsafe.Slice(in, int(count)) {
		values[i] = model.PreferenceValue{Bool: bool(pref.enabled), Uint: uint32(pref.number), String: C.GoString(pref.text)}
	}
	if !registry.ApplyPreferences(int(protocol), values) {
		return C.WB_INVALID
	}
	return C.WB_OK
}
