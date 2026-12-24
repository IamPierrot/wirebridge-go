package wirebridge

import (
	"math"
	"time"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

type (
	Value          = model.Value
	ExpertSeverity = model.ExpertSeverity
	ExpertGroup    = model.ExpertGroup
)

const (
	FieldIPv4   = model.FieldIPv4
	FieldIPv6   = model.FieldIPv6
	FieldMAC    = model.FieldMAC
	FieldFloat  = model.FieldFloat
	FieldDouble = model.FieldDouble
	FieldTime   = model.FieldTime // Unix seconds, 4 or 8 bytes; displayed in UTC.
	FieldBits   = model.FieldBits // Unsigned bits, most significant bit first.
	FieldExpert = model.FieldExpert
)

const (
	SeverityComment = model.SeverityComment
	SeverityChat    = model.SeverityChat
	SeverityNote    = model.SeverityNote
	SeverityWarning = model.SeverityWarning
	SeverityError   = model.SeverityError
)

const (
	GroupChecksum     = model.GroupChecksum
	GroupSequence     = model.GroupSequence
	GroupResponseCode = model.GroupResponseCode
	GroupRequestCode  = model.GroupRequestCode
	GroupUndecoded    = model.GroupUndecoded
	GroupReassemble   = model.GroupReassemble
	GroupMalformed    = model.GroupMalformed
	GroupDebug        = model.GroupDebug
	GroupProtocol     = model.GroupProtocol
	GroupSecurity     = model.GroupSecurity
	GroupComments     = model.GroupComments
	GroupDecryption   = model.GroupDecryption
	GroupAssumption   = model.GroupAssumption
	GroupDeprecated   = model.GroupDeprecated
	GroupReceive      = model.GroupReceive
	GroupInterface    = model.GroupInterface
	GroupDissectorBug = model.GroupDissectorBug
)

// Explicit values override packet decoding, not the highlighted byte range.
func BoolValue(b bool) Value {
	if b {
		return model.NewValue(FieldBool, 1, 0, "")
	}
	return model.NewValue(FieldBool, 0, 0, "")
}

func UintValue(n uint64) Value { return model.NewValue(FieldUint64, n, 0, "") }
func IntValue(n int64) Value   { return model.NewValue(FieldInt64, uint64(n), 0, "") }
func FloatValue(f float32) Value {
	return model.NewValue(FieldFloat, uint64(math.Float32bits(f)), 0, "")
}
func DoubleValue(f float64) Value { return model.NewValue(FieldDouble, math.Float64bits(f), 0, "") }
func TimeValue(t time.Time) Value {
	return model.NewValue(FieldTime, uint64(t.Unix()), uint32(t.Nanosecond()), "")
}
func IPv4Value(a [4]byte) Value    { return model.NewValue(FieldIPv4, 0, 0, string(a[:])) }
func IPv6Value(a [16]byte) Value   { return model.NewValue(FieldIPv6, 0, 0, string(a[:])) }
func MACValue(a [6]byte) Value     { return model.NewValue(FieldMAC, 0, 0, string(a[:])) }
func BytesValue(b []byte) Value    { return model.NewValue(FieldBytes, 0, 0, string(b)) }
func StringValue(s string) Value   { return model.NewValue(FieldString, 0, 0, s) }
func ExpertMessage(s string) Value { return model.NewValue(FieldExpert, 0, 0, s) }
