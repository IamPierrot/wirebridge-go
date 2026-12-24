package main

import (
	"time"

	wb "github.com/IamPierrot/wirebridge-go"
)

func main() {}

func init() {
	if err := wb.Register(wb.ProtocolSpec{
		Name: "WireBridge field coverage", ShortName: "WBF", Filter: "wbf",
		Bindings: []wb.Binding{{Table: "udp.port", Uint: 49001}},
		Fields: []wb.FieldSpec{
			{ID: 1, Name: "IPv4", Filter: "wbf.ipv4", Type: wb.FieldIPv4},
			{ID: 2, Name: "IPv6", Filter: "wbf.ipv6", Type: wb.FieldIPv6},
			{ID: 3, Name: "MAC", Filter: "wbf.mac", Type: wb.FieldMAC},
			{ID: 4, Name: "Single", Filter: "wbf.single", Type: wb.FieldFloat, Encoding: wb.EncodingLittleEndian},
			{ID: 5, Name: "Double", Filter: "wbf.double", Type: wb.FieldDouble},
			{ID: 6, Name: "Timestamp", Filter: "wbf.time", Type: wb.FieldTime},
			{ID: 7, Name: "Crossing", Filter: "wbf.bits", Type: wb.FieldBits, Values: map[uint64]string{225: "Handoff"}},
			{ID: 8, Name: "Reason", Filter: "wbf.warning", Type: wb.FieldExpert, Group: wb.GroupProtocol, Severity: wb.SeverityWarning},
			{ID: 9, Name: "Mode", Filter: "wbf.mode", Type: wb.FieldUint16, Bitmask: 0xf00, Encoding: wb.EncodingLittleEndian, Values: map[uint64]string{9: "Busy", 0: "Idle"}},
			{ID: 10, Name: "Flag", Filter: "wbf.flag", Type: wb.FieldBool, Bitmask: 4},
			{ID: 11, Name: "Wide", Filter: "wbf.wide", Type: wb.FieldUint64, Values: map[uint64]string{1 << 50: "Large"}},
			{ID: 12, Name: "Count", Filter: "wbf.count", Type: wb.FieldInt32},
			{ID: 13, Name: "Delta", Filter: "wbf.delta", Type: wb.FieldInt64},
			{ID: 14, Name: "Label", Filter: "wbf.label", Type: wb.FieldString},
			{ID: 15, Name: "C string", Filter: "wbf.cstring", Type: wb.FieldCString},
			{ID: 16, Name: "Bytes", Filter: "wbf.bytes", Type: wb.FieldBytes},
			{ID: 17, Name: "Generated", Filter: "wbf.generated", Type: wb.FieldNone},
			{ID: 18, Name: "Sequence gap", Filter: "wbf.gap", Type: wb.FieldExpert, Group: wb.GroupSequence, Severity: wb.SeverityNote},
			{ID: 19, Name: "Byte", Filter: "wbf.u8", Type: wb.FieldUint8},
			{ID: 20, Name: "Word", Filter: "wbf.u32", Type: wb.FieldUint32},
			{ID: 21, Name: "Signed byte", Filter: "wbf.i8", Type: wb.FieldInt8},
			{ID: 22, Name: "Signed short", Filter: "wbf.i16", Type: wb.FieldInt16},
		},
		Dissect: dissect,
	}); err != nil {
		panic(err)
	}
}

func dissect(p wb.Packet) (wb.Result, error) {
	if len(p.Data) < 16 {
		return wb.Result{}, nil
	}
	buf := []byte{0, 1, 0xff}
	value := wb.BytesValue(buf)
	buf[0] = 0xff
	return wb.Result{Accepted: true, Consumed: len(p.Data), Fields: []wb.ResultField{
		{ID: 1, Length: 4}, {ID: 2, Length: 16}, {ID: 3, Length: 6},
		{ID: 4, Offset: 3, Length: 4}, {ID: 5, Offset: 7, Length: 8}, {ID: 6, Length: 4},
		{ID: 7, Length: 2, BitOffset: 5, BitLength: 8},
		{ID: 9, Length: 2, Children: []wb.ResultField{{ID: 8, Offset: 1, Length: 1, Value: wb.ExpertMessage("Bad mode: 100% %s")}}},
		{ID: 10, Length: 1}, {ID: 18},
		{ID: 17, Generated: true, Children: []wb.ResultField{
			{ID: 1, Value: wb.IPv4Value([4]byte{192, 0, 2, 1})},
			{ID: 2, Value: wb.IPv6Value([16]byte{0x20, 1, 0xd, 0xb8, 15: 1})},
			{ID: 3, Value: wb.MACValue([6]byte{2, 1, 2, 3, 4, 5})},
			{ID: 4, Value: wb.FloatValue(1.25)}, {ID: 5, Value: wb.DoubleValue(-2.5)},
			{ID: 6, Value: wb.TimeValue(time.Unix(946684800, 123456789))},
			{ID: 9, Value: wb.UintValue(0)}, {ID: 9, Value: wb.UintValue(0x700)},
			{ID: 10, Value: wb.BoolValue(false)}, {ID: 10, Value: wb.BoolValue(true)},
			{ID: 11, Value: wb.UintValue(1 << 50)}, {ID: 12, Value: wb.IntValue(-42), Generated: true},
			{ID: 13, Value: wb.IntValue(-1 << 48)}, {ID: 14, Value: wb.StringValue("derived π")},
			{ID: 15, Value: wb.StringValue("without NUL")},
			{ID: 16, Offset: 1, Length: 1, Value: value},
			{ID: 19, Value: wb.UintValue(255)}, {ID: 20, Value: wb.UintValue(1<<32 - 1)},
			{ID: 21, Value: wb.IntValue(-128)}, {ID: 22, Value: wb.IntValue(-32768)},
		}},
	}}, nil
}
