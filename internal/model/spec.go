package model

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"
)

func text(s string) bool {
	return len(s) <= MaxString && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func name(s string) bool {
	return text(s) && strings.TrimSpace(s) != ""
}

// Use a conservative subset of EPAN filter names. Never accept expressions.
func identifier(s string) bool {
	if len(s) == 0 || len(s) > MaxString || s[0] < 'a' || s[0] > 'z' || s[len(s)-1] == '.' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' && s[i-1] != '.' {
			continue
		}
		return false
	}
	return true
}

func protocolFilter(s string) bool {
	if len(s) < 2 || !identifier(s) {
		return false
	}
	// EPAN reserves these display-filter tokens even when used alone.
	switch s {
	case "eq", "ne", "all_eq", "any_eq", "all_ne", "any_ne", "gt", "ge", "lt", "le",
		"bitand", "bitwise_and", "contains", "matches", "not", "and", "or", "xor",
		"in", "any", "all", "true", "false", "nan", "inf", "infinity":
		return false
	}
	return true
}

func compatible(f FieldSpec) bool {
	numeric := f.Encoding == EncodingDefault || f.Encoding == EncodingBigEndian || f.Encoding == EncodingLittleEndian
	if f.Type == FieldExpert {
		return f.Group >= GroupChecksum && f.Group <= GroupDissectorBug &&
			f.Severity >= SeverityComment && f.Severity <= SeverityError &&
			f.Display == DisplayNone && f.Encoding == EncodingDefault && f.Blurb == "" &&
			f.Bitmask == 0 && len(f.Values) == 0
	}
	if f.Group != 0 || f.Severity != 0 || !validLabels(f) {
		return false
	}
	switch f.Type {
	case FieldNone, FieldBytes, FieldIPv4, FieldIPv6, FieldMAC:
		return f.Display == DisplayNone && f.Encoding == EncodingDefault
	case FieldBool, FieldFloat, FieldDouble, FieldTime:
		return f.Display == DisplayNone && numeric
	case FieldBits:
		return f.Display <= DisplayHex && f.Encoding == EncodingDefault
	case FieldUint8, FieldUint16, FieldUint32, FieldUint64:
		return f.Display <= DisplayHex && numeric
	case FieldInt8, FieldInt16, FieldInt32, FieldInt64:
		return f.Display <= DisplayDecimal && numeric
	case FieldString, FieldCString:
		return f.Display == DisplayNone && (f.Encoding == EncodingDefault || f.Encoding == EncodingUTF8 || f.Encoding == EncodingASCII)
	}
	return false
}

func validBinding(b Binding) bool {
	if !identifier(b.Table) {
		return false
	}
	switch b.Kind {
	case BindingDecodeAs:
		return b.Uint == 0 && b.String == ""
	case BindingUint:
		if b.String != "" {
			return false
		}
	case BindingString:
		if b.Uint != 0 || !name(b.String) {
			return false
		}
	default:
		return false
	}
	// Other tables can be registered by plugins. The handoff checks the actual
	// EPAN table for existence, type and range before installing any bindings.
	switch b.Table {
	case "udp.port", "tcp.port", "sctp.port", "ethertype":
		return b.Kind == BindingUint && b.Uint <= math.MaxUint16
	case "ip.proto":
		return b.Kind == BindingUint && b.Uint <= math.MaxUint8
	case "media_type":
		return b.Kind == BindingString
	}
	return true
}

// Fields is the immutable, protocol-local result validation index.
type Fields map[FieldID]FieldType

// ValidateSpec validates bounded descriptors before building lookup indexes.
// The registry checks names and selectors for conflicts across the bundle.
func ValidateSpec(s ProtocolSpec) (Fields, error) {
	switch {
	case !name(s.Name) || !name(s.ShortName) || !protocolFilter(s.Filter):
		return nil, errors.New("invalid protocol name, short name or filter")
	case s.Dissect == nil:
		return nil, errors.New("missing Dissect callback")
	case len(s.Fields) > MaxFields || len(s.Bindings) > MaxFields || len(s.Heuristics) > MaxHeuristics:
		return nil, errors.New("too many fields, bindings or heuristics")
	case len(s.Tables) > MaxTables:
		return nil, errors.New("too many dissector tables")
	case s.Cache.MaxEntries < 0 || s.Cache.MaxBytes < 0 || s.Cache.Enabled && (s.Cache.MaxEntries == 0 || s.Cache.MaxBytes == 0):
		return nil, errors.New("enabled cache requires positive entry and byte limits")
	}
	if err := validatePreferences(s.Filter, s.Preferences); err != nil {
		return nil, err
	}
	fields := make(Fields, len(s.Fields))
	prefix := s.Filter + "."
	valueCount := 0
	for i, f := range s.Fields {
		valueCount += len(f.Values)
		if valueCount > MaxFields {
			return nil, errors.New("too many value strings")
		}
		if !name(f.Name) || !text(f.Blurb) || !identifier(f.Filter) || !strings.HasPrefix(f.Filter, prefix) {
			return nil, fmt.Errorf("field %d: invalid name, blurb or qualified filter", i)
		}
		if !compatible(f) {
			return nil, fmt.Errorf("field %d: incompatible field options", i)
		}
		if _, exists := fields[f.ID]; exists {
			return nil, fmt.Errorf("duplicate field ID %d", f.ID)
		}
		fields[f.ID] = f.Type
	}
	for i, t := range s.Tables {
		if !identifier(t.Table) || !name(t.Name) || t.Kind > BindingString {
			return nil, fmt.Errorf("table %d: invalid identifier, name or selector type", i)
		}
	}
	for i, b := range s.Bindings {
		if !validBinding(b) {
			return nil, fmt.Errorf("binding %d: invalid table, selector type or range", i)
		}
	}
	for i, h := range s.Heuristics {
		if !identifier(h.Parent) || !identifier(h.Name) || h.Match == nil {
			return nil, fmt.Errorf("heuristic %d: invalid parent, name or Match callback", i)
		}
	}
	return fields, nil
}
