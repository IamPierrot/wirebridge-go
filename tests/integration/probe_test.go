//go:build integration

package integration

import (
	"strings"
	"testing"
)

func TestMetadata(t *testing.T) {
	h := isolate(t)
	h.install("testdata/probe")
	for _, pass := range []struct{ option, visited string }{{"", "false"}, {"-2", "true"}} {
		args := []string{"-c", "18", "-Y", "wbprobe", "-T", "fields", "-e", "_ws.col.info"}
		if pass.option != "" {
			args = append(args, pass.option)
		}
		rows := strings.Split(h.read(args...), "\n")
		want := []string{
			"15 192.0.2.1 192.0.2.2 true 51014 49005 4/4 ",
			"16 192.0.2.1 192.0.2.2 true 51015 49005 1/4 ",
			"17 02:00:00:00:00:01 02:00:00:00:00:02 false 0 0 4/4 ",
			"18 192.0.2.1 192.0.2.2 true 51017 49005 60004/60004 ",
		}
		if len(rows) != len(want) {
			t.Fatalf("unexpected probe packets: %q", rows)
		}
		for i, prefix := range want {
			stack, ok := strings.CutPrefix(rows[i], prefix+pass.visited+" ")
			if !ok || !strings.Contains(stack, "eth") || strings.Contains(stack, "ip:udp") != (i != 2) {
				t.Errorf("metadata: got %q, want %q with visited=%s and parent layers", rows[i], prefix, pass.visited)
			}
		}
	}
}

func TestInvalidResults(t *testing.T) {
	h := isolate(t)
	args := []string{"-n", "-r", h.capture, "-Y", "frame.number >= 19 && frame.number <= 34", "-T", "fields",
		"-e", "frame.number", "-e", "frame.protocols", "-e", "_ws.col.protocol", "-e", "_ws.col.info"}
	baseline := h.run(args...)
	h.install("testdata/probe")
	got, diagnostics := h.tshark(args...)
	equal(t, got, baseline)
	if !strings.Contains(diagnostics, "wirebridge:") {
		t.Fatalf("no callback diagnostic: %s", diagnostics)
	}
	// No invalid packet may have even a partial tree. The last valid packet
	// must still be accepted in the same host after errors and panics.
	got, _ = h.tshark("-n", "-r", h.capture, "-Y", "wbprobe || wbprobe.op", "-T", "fields", "-e", "frame.number", "-e", "wbprobe.op")
	equal(t, got, "15\t77\n16\t\n17\t77\n18\t77\n35\t77")
}

func TestHeuristicFailures(t *testing.T) {
	h := isolate(t)
	args := []string{"-n", "-r", h.capture, "-c", "9", "-Y", "frame.number >= 8", "-T", "fields",
		"-e", "frame.number", "-e", "frame.protocols", "-e", "_ws.col.protocol", "-e", "_ws.col.info"}
	baseline := h.run(args...)
	h.install("testdata/probe")
	h.env = append(h.env, "WB_INVALID=heuristic")
	got, diagnostics := h.tshark(args...)
	equal(t, got, baseline)
	if !strings.Contains(diagnostics, "wirebridge:") {
		t.Fatalf("no heuristic diagnostic: %s", diagnostics)
	}
}

func TestInvalidRegistration(t *testing.T) {
	h := isolate(t)
	args := []string{"-n", "-r", h.capture, "-c", "18", "-T", "fields", "-e", "frame.number", "-e", "frame.protocols", "-e", "_ws.col.protocol", "-e", "_ws.col.info"}
	baseline := h.run(args...)
	h.install("testdata/probe")
	for _, bad := range []string{"field", "duplicate", "table", "kind", "range", "parent", "setup"} {
		h.env = append(h.env, "WB_INVALID="+bad)
		got, diagnostics := h.tshark(args...)
		h.env = h.env[:len(h.env)-1]
		if !strings.Contains(diagnostics, "wirebridge:") && !strings.Contains(diagnostics, "wbprobe registration:") {
			t.Errorf("invalid %s: missing diagnostic: %s", bad, diagnostics)
		}
		if got != baseline {
			t.Errorf("invalid %s left an active binding:\n%s", bad, got)
		}
	}
}
