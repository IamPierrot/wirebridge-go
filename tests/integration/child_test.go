//go:build integration

package integration

import (
	"strings"
	"testing"
)

func TestChild(t *testing.T) {
	h := isolate(t)
	badFrames := []string{"-n", "-r", h.capture, "-Y", "frame.number == 16 || frame.number in {19..22}", "-T", "fields",
		"-e", "frame.number", "-e", "frame.protocols", "-e", "_ws.col.protocol", "-e", "_ws.col.info", "-e", "data.data"}
	baseline := h.run(badFrames...)
	h.install("testdata/child")
	t.Run("dispatch", func(t *testing.T) {
		sub := *h
		sub.t = t
		args := []string{"-Y", "wbparent", "-T", "fields", "-e", "frame.number", "-e", "wbparent.tag", "-e", "data.data",
			"-e", "wbnum.body", "-e", "wbleaf.byte", "-e", "_ws.col.protocol", "-e", "_ws.col.info"}
		const fields = "\t77\t4554\tET\t84,77,65\tWBLEAF\tapplication/x-wb-child"
		want := "15" + fields + "\n35" + fields
		equal(t, sub.read(args...), want)
		equal(t, sub.read(append([]string{"-2"}, args...)...), want)
	})
	for _, mode := range []string{"invalid", "collision", "cycle", "fanout", "exception"} {
		t.Run(mode, func(t *testing.T) {
			sub := *h
			sub.t = t
			sub.env = append(h.env, "WB_INVALID="+mode)
			switch mode {
			case "invalid":
				got, diagnostics := sub.tshark(badFrames...)
				equal(t, got, baseline)
				if strings.Count(diagnostics, "wirebridge: wbparent: invalid packet or result") != 5 {
					t.Fatalf("expected five rejected batches: %q", diagnostics)
				}
				return
			case "collision":
				got, diagnostics := sub.tshark("-n", "-r", h.capture, "-Y", "frame.number == 15", "-T", "fields", "-e", "frame.protocols")
				if strings.Contains(got, "wbparent") || !strings.Contains(diagnostics, "duplicate dissector table") {
					t.Fatalf("duplicate table not rejected: %q %q", got, diagnostics)
				}
				return
			}
			got, diagnostics := sub.tshark("-n", "-r", h.capture, "-Y", "wbparent", "-T", "fields",
				"-e", "frame.number", "-e", "wbparent.tag", "-e", "data.data", "-e", "wbnum.body")
			count, message := 9, "nesting limit"
			switch mode {
			case "fanout":
				count = 65
			case "exception":
				count, message = 1, "EPAN exception"
			}
			equal(t, got, "15\t"+strings.Repeat("77,", count-1)+"77\t\t\n35\t77\t4554\tET")
			if !strings.Contains(diagnostics, "wirebridge: child: "+message) {
				t.Fatalf("missing %s diagnostic: %q", mode, diagnostics)
			}
		})
	}
}
