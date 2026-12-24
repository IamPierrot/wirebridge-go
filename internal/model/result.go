package model

import (
	"bytes"
	"errors"
	"fmt"
)

// ValidatePacket checks snapshot bounds before running any user code.
func ValidatePacket(p Packet) error {
	if p.CapturedLength != len(p.Data) || len(p.Data) > MaxPayload || p.ReportedLength < 0 {
		return errors.New("invalid captured or reported length")
	}
	if p.CanDesegment && p.ReportedLength != p.CapturedLength {
		return errors.New("cannot desegment a truncated TCP buffer")
	}
	if !text(p.Src) || !text(p.Dst) || !text(p.StringSelector) || len(p.Layers) > MaxLayers {
		return errors.New("invalid packet metadata")
	}
	for _, layer := range p.Layers {
		if !text(layer) {
			return errors.New("invalid layer name")
		}
	}
	return nil
}

// Validate checks the whole accepted tree before any fields can reach EPAN.
func (fields Fields) Validate(r Result, data []byte) error {
	if !r.Accepted {
		return nil
	}
	if r.Consumed <= 0 || r.Consumed > len(data) || len(data) > MaxPayload {
		return errors.New("consumed length outside captured data")
	}
	if r.DesegmentLength != 0 {
		if r.Consumed != len(data) || r.DesegmentOffset < 0 || r.DesegmentOffset >= len(data) {
			return errors.New("invalid TCP consumed length or incomplete PDU offset")
		}
		room := MaxPayload - (len(data) - r.DesegmentOffset)
		if room == 0 || r.DesegmentLength < DesegmentOneMoreSegment || r.DesegmentLength > room {
			return errors.New("invalid TCP desegmentation length")
		}
		if r.DesegmentOffset == 0 && len(r.Fields) != 0 {
			return errors.New("fields without a complete TCP PDU")
		}
		data = data[:r.DesegmentOffset]
	} else if r.DesegmentOffset != 0 {
		return errors.New("TCP desegmentation offset without a length")
	}
	if !text(r.Protocol) || !text(r.Info) {
		return errors.New("invalid protocol or info column")
	}
	if len(r.Calls) > MaxCalls {
		return errors.New("too many child calls")
	}
	for i, c := range r.Calls {
		if c.Offset < 0 || c.Offset > len(data) || c.Length <= 0 || c.Length > len(data)-c.Offset {
			return fmt.Errorf("child %d outside captured data", i)
		}
		if c.Handle != "" {
			if !name(c.Handle) || c.Binding != (Binding{}) {
				return fmt.Errorf("child %d: invalid or ambiguous handle", i)
			}
		} else if c.Binding.Kind == BindingDecodeAs || !validBinding(c.Binding) {
			return fmt.Errorf("child %d: invalid table selector", i)
		}
	}
	remaining := MaxFields
	return fields.walk(r.Fields, data, 1, &remaining)
}

func (fields Fields) walk(nodes []ResultField, data []byte, depth int, remaining *int) error {
	// Charge each occurrence, including aliases. The depth bound also stops cycles.
	if depth > MaxDepth || len(nodes) > *remaining {
		return errors.New("field depth or count limit exceeded")
	}
	*remaining -= len(nodes)
	for _, f := range nodes {
		t, ok := fields[f.ID]
		if !ok {
			return fmt.Errorf("unknown field ID %d", f.ID)
		}
		if f.Offset < 0 || f.Offset > len(data) || f.Length < 0 || f.Length > len(data)-f.Offset {
			return fmt.Errorf("field %d outside captured data", f.ID)
		}
		if !validField(t, &f, data[f.Offset:f.Offset+f.Length]) {
			return fmt.Errorf("field %d has invalid value or range", f.ID)
		}
		if len(f.Children) != 0 {
			if err := fields.walk(f.Children, data, depth+1, remaining); err != nil {
				return err
			}
		}
	}
	return nil
}

func validRange(t FieldType, data []byte) bool {
	switch t {
	case FieldNone, FieldBytes, FieldString:
		return true
	case FieldBool, FieldInt8, FieldUint8:
		return len(data) == 1
	case FieldInt16, FieldUint16:
		return len(data) == 2
	case FieldIPv6:
		return len(data) == 16
	case FieldMAC:
		return len(data) == 6
	case FieldTime:
		return len(data) == 4 || len(data) == 8
	case FieldInt32, FieldUint32, FieldIPv4, FieldFloat:
		return len(data) == 4
	case FieldInt64, FieldUint64, FieldDouble:
		return len(data) == 8
	case FieldCString:
		return len(data) != 0 && bytes.IndexByte(data, 0) == len(data)-1
	}
	return false
}
