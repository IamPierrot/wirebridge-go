//go:build integration

package integration

import "testing"

func TestMultiProtocol(t *testing.T) {
	h := isolate(t)
	h.install("../../examples/multi")
	equal(t, h.fields("wba || wbb", "frame.number", "_ws.col.protocol", "wba.value", "wbb.value"),
		"11\tWBA\t1\t\n12\tWBB\t\t2\n13\tWBA\t3\t\n14\tWBB\t\t4")
	// A disabled slot must not prevent its sibling on the same parent from running.
	equal(t, h.read("--disable-heuristic", "wba_udp", "-Y", "wba || wbb", "-T", "fields", "-e", "frame.number"), "11\n12\n14")
}

func TestIndependentPlugins(t *testing.T) {
	h := isolate(t)
	h.install("../../examples/external-consumer")
	h.install("../../examples/multi")
	equal(t, h.read("-2", "-Y", "wbext || wba || wbb", "-T", "fields", "-e", "frame.number", "-e", "_ws.col.protocol"),
		"1\tWBEXT\n11\tWBA\n12\tWBB\n13\tWBA\n14\tWBB")
}
