package wirebridge

import "github.com/IamPierrot/wirebridge-go/internal/model"

// Field and binding identifiers are local SDK values, not Wireshark constants.
type (
	FieldID          = model.FieldID
	FieldType        = model.FieldType
	Display          = model.Display
	Encoding         = model.Encoding
	BindingKind      = model.BindingKind
	CachePolicy      = model.CachePolicy
	State            = model.State
	StateScope       = model.StateScope
	FieldSpec        = model.FieldSpec
	Binding          = model.Binding
	TableSpec        = model.TableSpec
	ChildCall        = model.ChildCall
	HeuristicBinding = model.HeuristicBinding
	ProtocolSpec     = model.ProtocolSpec
	Packet           = model.Packet
	ResultField      = model.ResultField
	Result           = model.Result
)

// State namespaces are private to the protocol and current capture.
const (
	CaptureScope      = model.CaptureScope
	ConversationScope = model.ConversationScope
	FrameScope        = model.FrameScope
)

// FieldNone groups children. FieldBool occupies one byte. FieldString has a
// fixed length; FieldCString includes its terminating NUL in the range.
const (
	FieldNone    = model.FieldNone
	FieldBool    = model.FieldBool
	FieldUint8   = model.FieldUint8
	FieldUint16  = model.FieldUint16
	FieldUint32  = model.FieldUint32
	FieldUint64  = model.FieldUint64
	FieldInt8    = model.FieldInt8
	FieldInt16   = model.FieldInt16
	FieldInt32   = model.FieldInt32
	FieldInt64   = model.FieldInt64
	FieldString  = model.FieldString
	FieldCString = model.FieldCString
	FieldBytes   = model.FieldBytes
)

// Integers default to decimal. Hexadecimal is for unsigned integers only.
const (
	DisplayNone    = model.DisplayNone
	DisplayDecimal = model.DisplayDecimal
	DisplayHex     = model.DisplayHex
)

// Default encoding is big-endian for integers and UTF-8 for strings.
const (
	EncodingDefault      = model.EncodingDefault
	EncodingBigEndian    = model.EncodingBigEndian
	EncodingLittleEndian = model.EncodingLittleEndian
	EncodingUTF8         = model.EncodingUTF8
	EncodingASCII        = model.EncodingASCII
)

// BindingDecodeAs offers the protocol without claiming a default selector.
const (
	BindingUint     = model.BindingUint
	BindingString   = model.BindingString
	BindingDecodeAs = model.BindingDecodeAs
)

// DesegmentOneMoreSegment requests more TCP data before the PDU size is known.
const DesegmentOneMoreSegment = model.DesegmentOneMoreSegment
