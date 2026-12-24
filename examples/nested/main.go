// The 46-byte message groups two tags, a numeric record and text/binary data.
package main

import (
	"log"

	wb "github.com/IamPierrot/wirebridge-go"
)

const (
	record wb.FieldID = iota + 1
	tag
	numbers
	u16
	u32
	u64
	i8
	i16
	i32
	i64
	flag
	status
	label
	name
	blob
)

func init() {
	err := wb.Register(wb.ProtocolSpec{
		Name: "WireBridge Record", ShortName: "WBNEST", Filter: "wbnest",
		Bindings: []wb.Binding{{Table: "udp.port", Kind: wb.BindingUint, Uint: 49001}},
		Fields: []wb.FieldSpec{
			{ID: record, Name: "Record", Filter: "wbnest.record", Type: wb.FieldNone},
			{ID: tag, Name: "Tag", Filter: "wbnest.tag", Type: wb.FieldUint8},
			{ID: numbers, Name: "Numbers", Filter: "wbnest.numbers", Type: wb.FieldNone},
			{ID: u16, Name: "Unsigned 16", Filter: "wbnest.u16", Type: wb.FieldUint16, Encoding: wb.EncodingLittleEndian},
			{ID: u32, Name: "Unsigned 32", Filter: "wbnest.u32", Type: wb.FieldUint32, Encoding: wb.EncodingLittleEndian},
			{ID: u64, Name: "Unsigned 64", Filter: "wbnest.u64", Type: wb.FieldUint64, Encoding: wb.EncodingLittleEndian},
			{ID: i8, Name: "Signed 8", Filter: "wbnest.i8", Type: wb.FieldInt8},
			{ID: i16, Name: "Signed 16", Filter: "wbnest.i16", Type: wb.FieldInt16, Encoding: wb.EncodingLittleEndian},
			{ID: i32, Name: "Signed 32", Filter: "wbnest.i32", Type: wb.FieldInt32, Encoding: wb.EncodingLittleEndian},
			{ID: i64, Name: "Signed 64", Filter: "wbnest.i64", Type: wb.FieldInt64, Encoding: wb.EncodingBigEndian},
			{ID: flag, Name: "Flag", Filter: "wbnest.flag", Type: wb.FieldBool},
			{ID: status, Name: "Status", Filter: "wbnest.status", Type: wb.FieldString, Encoding: wb.EncodingASCII},
			{ID: label, Name: "Label", Filter: "wbnest.label", Type: wb.FieldString, Encoding: wb.EncodingUTF8},
			{ID: name, Name: "Name", Filter: "wbnest.name", Type: wb.FieldCString, Encoding: wb.EncodingASCII},
			{ID: blob, Name: "Blob", Filter: "wbnest.blob", Type: wb.FieldBytes, Blurb: "Opaque trailer"},
		},
		Dissect: dissect,
	})
	if err != nil {
		log.Printf("wbnest registration: %v", err)
	}
}

func dissect(p wb.Packet) (wb.Result, error) {
	if len(p.Data) != 46 || p.Data[41] != 0 {
		return wb.Result{}, nil
	}
	return wb.Result{
		Accepted: true, Consumed: 46, Protocol: "RECORD", Info: "Nested record",
		Fields: []wb.ResultField{{ID: record, Length: 46, Children: []wb.ResultField{
			{ID: tag, Offset: 0, Length: 1},
			{ID: tag, Offset: 1, Length: 1},
			{ID: numbers, Offset: 2, Length: 31, Children: []wb.ResultField{
				{ID: u16, Offset: 2, Length: 2},
				{ID: u32, Offset: 4, Length: 4},
				{ID: u64, Offset: 8, Length: 8},
				{ID: i8, Offset: 16, Length: 1},
				{ID: i16, Offset: 17, Length: 2},
				{ID: i32, Offset: 19, Length: 4},
				{ID: i64, Offset: 23, Length: 8},
				{ID: flag, Offset: 31, Length: 1},
				{ID: flag, Offset: 32, Length: 1},
			}},
			{ID: status, Offset: 33, Length: 2},
			{ID: label, Offset: 35, Length: 3},
			{ID: name, Offset: 38, Length: 4},
			{ID: blob, Offset: 42, Length: 4},
		}}},
	}, nil
}

func main() {}
