//go:build integration

package integration

import "testing"

func TestDetection(t *testing.T) {
	h := isolate(t)
	miss := h.fields("frame.number == 9", "frame.protocols", "_ws.col.protocol", "_ws.col.info")
	h.install("../../examples/heuristic")
	equal(t, h.fields("frame.number == 9", "frame.protocols", "_ws.col.protocol", "_ws.col.info"), miss)
	for _, options := range [][]string{nil, {"-2"}, {"-o", "udp.try_heuristic_first:TRUE"}} {
		args := append(options, "-Y", "wbguess", "-T", "fields", "-e", "frame.number", "-e", "wbguess.code")
		equal(t, h.read(args...), "7\td\n8\th\n10\ta,b")
	}
	// Disable just the heuristic: UDP port and HTTP string bindings still work.
	equal(t, h.read("--disable-heuristic", "wbguess_udp", "-Y", "wbguess", "-T", "fields", "-e", "frame.number"), "7\n10")
	equal(t, h.fields(`http.content_type == "application/x-wirebridge" && wbguess`, "wbguess.code"), "a,b")
}
