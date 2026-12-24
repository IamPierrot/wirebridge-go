package model

import (
	"math"
	"math/bits"
	"strings"
)

type ExpertSeverity uint8

const (
	SeverityComment ExpertSeverity = iota + 1
	SeverityChat
	SeverityNote
	SeverityWarning
	SeverityError
)

type ExpertGroup uint8

const (
	GroupChecksum ExpertGroup = iota + 1
	GroupSequence
	GroupResponseCode
	GroupRequestCode
	GroupUndecoded
	GroupReassemble
	GroupMalformed
	GroupDebug
	GroupProtocol
	GroupSecurity
	GroupComments
	GroupDecryption
	GroupAssumption
	GroupDeprecated
	GroupReceive
	GroupInterface
	GroupDissectorBug
)

// Value is immutable. Its zero value requests decoding from the packet.
type Value struct {
	data   string
	number uint64
	nanos  uint32
	kind   FieldType
}

func NewValue(kind FieldType, number uint64, nanos uint32, data string) Value {
	return Value{kind: kind, number: number, nanos: nanos, data: data}
}

func ValueData(v Value) string { return v.data }

func ValueParts(v Value) (FieldType, uint64, uint32) { return v.kind, v.number, v.nanos }

func CloneValue(v Value) Value {
	v.data = strings.Clone(v.data)
	return v
}

var unsignedMax = [...]uint64{FieldUint8: math.MaxUint8, FieldUint16: math.MaxUint16, FieldUint32: math.MaxUint32, FieldUint64: math.MaxUint64}

func validLabels(f FieldSpec) bool {
	if f.Bitmask == 0 && len(f.Values) == 0 {
		return true
	}
	if f.Type == FieldBool {
		return f.Bitmask <= math.MaxUint8 && len(f.Values) == 0
	}
	limit := uint64(math.MaxUint64)
	if f.Type != FieldBits {
		if f.Type < FieldUint8 || f.Type > FieldUint64 {
			return false
		}
		limit = unsignedMax[f.Type]
	} else if f.Bitmask != 0 {
		return false
	}
	if f.Bitmask != 0 {
		if f.Bitmask > limit {
			return false
		}
		limit = f.Bitmask >> bits.TrailingZeros64(f.Bitmask)
	}
	for n, label := range f.Values {
		if n&^limit != 0 || !name(label) {
			return false
		}
	}
	return true
}

func validField(t FieldType, f *ResultField, data []byte) bool {
	v := f.Value
	if t == FieldBits {
		return v.kind == FieldNone && f.BitOffset < 8 && f.BitLength > 0 && f.BitLength <= 64 &&
			len(data) == (int(f.BitOffset)+int(f.BitLength)+7)/8
	}
	if f.BitOffset != 0 || f.BitLength != 0 {
		return false
	}
	if t == FieldExpert {
		return !f.Generated && len(f.Children) == 0 && (v.kind == FieldNone || v.kind == FieldExpert && name(v.data))
	}
	if v.kind == FieldNone {
		return validRange(t, data)
	}
	switch t {
	case FieldBool:
		return v.kind == t && v.number <= 1
	case FieldUint8, FieldUint16, FieldUint32, FieldUint64:
		return v.kind == FieldUint64 && v.number <= unsignedMax[t]
	case FieldInt8, FieldInt16, FieldInt32, FieldInt64:
		max := int64(unsignedMax[FieldUint8+t-FieldInt8] >> 1)
		return v.kind == FieldInt64 && int64(v.number) >= -max-1 && int64(v.number) <= max
	case FieldString, FieldCString:
		return v.kind == FieldString && text(v.data)
	case FieldBytes:
		return v.kind == t && len(v.data) <= MaxString
	case FieldIPv4, FieldIPv6, FieldMAC:
		return v.kind == t && validRange(t, []byte(v.data))
	case FieldFloat:
		return v.kind == t && v.number <= math.MaxUint32
	case FieldDouble:
		return v.kind == t
	case FieldTime:
		return v.kind == t && v.nanos < 1e9
	}
	return false
}
