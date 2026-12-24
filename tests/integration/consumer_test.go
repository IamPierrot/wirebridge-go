//go:build integration

package integration

import (
	"strings"
	"testing"
)

func TestMinimal(t *testing.T) {
	h := isolate(t)
	original := h.fields("frame.number == 1", "_ws.col.info")
	h.install("../../examples/minimal")
	equal(t, h.fields("wbmini", "frame.number", "_ws.col.protocol", "_ws.col.info"), "1\tWBMINI\t"+original)
	// A normal summary does not require a full protocol tree.
	if line := h.read("-c", "1"); !strings.Contains(line, "WBMINI") {
		t.Fatalf("missing protocol in summary: %s", line)
	}
}

func TestExternalConsumer(t *testing.T) {
	h := isolate(t)
	h.install("../../examples/external-consumer")
	equal(t, h.fields("wbext", "frame.number", "wbext.kind", "_ws.col.protocol", "_ws.col.info"),
		"1\t42\tWBEXT\tExternal datagram")
}
