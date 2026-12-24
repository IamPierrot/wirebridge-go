package model

import (
	"strings"
	"testing"
)

func TestPreferencesValidation(t *testing.T) {
	s := spec()
	for _, table := range []string{"udp.port", "tcp.port", "sctp.port"} {
		s.Preferences = []PreferenceSpec{{Name: "ports.service", Title: "Service port", Kind: PreferencePort, Table: table, Uint: 65535}}
		if _, err := ValidateSpec(s); err != nil {
			t.Errorf("%s: %v", table, err)
		}
	}
	for _, p := range []PreferenceSpec{
		{Name: "ex.port", Title: "Qualified"},
		{Name: "ex_port", Title: "Prefixed"},
		{Name: "upperCase", Title: "Case"},
		{Name: "bad-key", Title: "Invalid character"},
		{Name: "bad..key", Title: "Empty segment"},
		{Name: "key"},
		{Name: "key", Title: "Unknown", Kind: 255},
		{Name: "key", Title: "Invalid description", Description: "bad\x00text"},
		{Name: "key", Title: "Invalid default", Kind: PreferenceString, String: strings.Repeat("s", MaxString+1)},
		{Name: "key", Title: "Mismatched default", Kind: PreferenceUint, Bool: true},
		{Name: "key", Title: "Mismatched table", Kind: PreferenceBool, Table: "udp.port"},
		{Name: "key", Title: "Not a port", Kind: PreferencePort, Table: "ethertype"},
		{Name: "key", Title: "Invalid port", Kind: PreferencePort, Table: "udp.port", Uint: 65536},
	} {
		s.Preferences = []PreferenceSpec{p}
		if _, err := ValidateSpec(s); err == nil {
			t.Errorf("accepted invalid preference: %s %s", p.Name, p.Title)
		}
	}
	s.Preferences = []PreferenceSpec{{Name: "key", Title: "One"}, {Name: "key", Title: "Two", Kind: PreferenceUint}}
	if _, err := ValidateSpec(s); err == nil {
		t.Fatal("duplicate preference name accepted")
	}
}
