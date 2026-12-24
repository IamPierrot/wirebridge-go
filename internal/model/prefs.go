package model

import (
	"fmt"
	"math"
	"strings"
)

const MaxPreferences = 64

type PreferenceKind uint8

const (
	PreferenceBool PreferenceKind = iota
	PreferenceUint
	PreferenceString
	PreferencePort
)

// PreferenceSpec defines a protocol-local preference. The matching Bool, Uint
// or String field is its default. A port uses Uint and Table; zero disables it.
type PreferenceSpec struct {
	Name        string
	Title       string
	Description string
	Kind        PreferenceKind
	Bool        bool
	Uint        uint32
	String      string
	Table       string
}

type PreferenceValue struct {
	Bool   bool
	Uint   uint32
	String string
}

func (s PreferenceSpec) defaultValue() PreferenceValue {
	return PreferenceValue{Bool: s.Bool, Uint: s.Uint, String: s.String}
}

func (v PreferenceValue) ValidFor(s PreferenceSpec) bool {
	switch s.Kind {
	case PreferenceBool:
		return s.Table == "" && v.Uint == 0 && v.String == ""
	case PreferenceUint:
		return s.Table == "" && !v.Bool && v.String == ""
	case PreferenceString:
		return s.Table == "" && !v.Bool && v.Uint == 0 && text(v.String)
	case PreferencePort:
		return (s.Table == "udp.port" || s.Table == "tcp.port" || s.Table == "sctp.port") &&
			!v.Bool && v.String == "" && v.Uint <= math.MaxUint16
	}
	return false
}

func validatePreferences(filter string, specs []PreferenceSpec) error {
	if len(specs) > MaxPreferences {
		return fmt.Errorf("too many preferences (maximum %d)", MaxPreferences)
	}
	seen := make(map[string]bool, len(specs))
	for i, s := range specs {
		if !identifier(s.Name) || strings.Contains(s.Name, "-") || strings.HasPrefix(s.Name, filter+".") ||
			strings.HasPrefix(s.Name, filter+"_") || !name(s.Title) || !text(s.Description) || !s.defaultValue().ValidFor(s) {
			return fmt.Errorf("preference %d: invalid name, title, description, kind or default", i)
		}
		if seen[s.Name] {
			return fmt.Errorf("duplicate preference %q", s.Name)
		}
		seen[s.Name] = true
	}
	return nil
}

// Preferences is an immutable snapshot. Missing names and mismatched types
// return the Go zero value. Ports are read with Uint.
type Preferences struct {
	values map[string]PreferenceValue
}

func (p Preferences) Bool(name string) bool     { return p.values[name].Bool }
func (p Preferences) Uint(name string) uint32   { return p.values[name].Uint }
func (p Preferences) String(name string) string { return p.values[name].String }

func (v PreferenceValue) Matches(p Preferences, name string) bool { return p.values[name] == v }

// NewPreferences copies validated values in registration order, or the defaults.
func NewPreferences(specs []PreferenceSpec, values []PreferenceValue) Preferences {
	if len(specs) == 0 {
		return Preferences{}
	}
	p := Preferences{values: make(map[string]PreferenceValue, len(specs))}
	for i, s := range specs {
		v := s.defaultValue()
		if values != nil {
			v = values[i]
		}
		p.values[s.Name] = v
	}
	return p
}
