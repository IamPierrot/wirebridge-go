//go:build integration

package integration

import (
	"strings"
	"testing"
)

func TestPreferences(t *testing.T) {
	h := isolate(t)
	h.install("testdata/prefs")
	fields := []string{"-n", "-r", h.capture, "-Y", "wbprefs", "-T", "fields", "-e", "frame.number", "-e", "_ws.col.info"}
	const defaults = "7\tdefault 7 false 49003\n11\tdefault 7 false 49003"
	t.Run("defaults", func(t *testing.T) {
		decodes := h.run("-G", "decodes")
		for _, selector := range []string{"tcp.port\t49021\twbprefs", "sctp.port\t49022\twbprefs"} {
			if !strings.Contains(decodes, selector) {
				t.Errorf("missing default selector %s", selector)
			}
		}
		equal(t, h.run(fields...), defaults)
	})
	t.Run("new port and callback snapshots", func(t *testing.T) {
		args := []string{"-2", "-o", "wbprefs.port:49004", "-o", "wbprefs.detect:TRUE", "-o", "wbprefs.limit:42", "-o", "wbprefs.label:custom"}
		equal(t, h.run(append(args, fields...)...), "7\tcustom 42 true 49004\n8\tcustom 42 true 49004\n12\tcustom 42 true 49004")
	})
	t.Run("settings only", func(t *testing.T) {
		args := []string{"-o", "wbprefs.limit:0", "-o", "wbprefs.label:changed"}
		equal(t, h.run(append(args, fields...)...), "7\tchanged 0 false 49003\n11\tchanged 0 false 49003")
	})
	t.Run("disable only the configurable binding", func(t *testing.T) {
		equal(t, h.run(append([]string{"-o", "wbprefs.port:0"}, fields...)...), "7\tdefault 7 false 0")
	})
	for _, tc := range []struct{ name, option string }{
		{"out of range", "wbprefs.port:65536"},
		{"occupied", "wbprefs.port:49002"},
		{"oversized string", "wbprefs.label:" + strings.Repeat("x", 4097)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"-o", tc.option, "-o", "wbprefs.limit:42"}
			out, diagnostics := h.tshark(append(args, fields...)...)
			equal(t, out, defaults)
			if !strings.Contains(diagnostics, "invalid preferences or port already in use") {
				t.Fatalf("missing preference diagnostic: %s", diagnostics)
			}
		})
	}
}
