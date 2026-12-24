//go:build integration

package integration

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestMMT(t *testing.T) {
	h := isolate(t)
	rejected := func() string {
		return h.fields("frame.number >= 2 && frame.number <= 5", "frame.number", "frame.protocols", "_ws.col.protocol", "_ws.col.info")
	}
	baseline := rejected()
	h.install("../../examples/mmt")
	if !strings.Contains(h.run("-G", "protocols"), "MMT Protocol\tMMT\tmmt\t") {
		t.Fatal("MMT not in protocol registry")
	}
	fields := h.run("-G", "fields,mmt")
	for _, text := range []string{"mmt.type\tType", "mmt.conn_id\tConnection ID", "mmt.pkt_num\tPacket Number"} {
		if !strings.Contains(fields, text) {
			t.Fatalf("missing %q in field registry:\n%s", text, fields)
		}
	}
	equal(t, rejected(), baseline)
	equal(t, h.fields("mmt", "frame.number", "mmt.type", "mmt.conn_id", "mmt.pkt_num", "_ws.col.protocol", "_ws.col.info"),
		"1\t0x2a\t0x01020304\t72623859790382856\tMMT\tType: 42")
	equal(t, h.fields("mmt.type == 42 && mmt.conn_id == 0x01020304 && mmt.pkt_num == 72623859790382856", "frame.number"), "1")
	if out := h.read("-2", "-Y", "mmt"); strings.Contains(out, "\n") || !strings.Contains(out, "Type: 42") {
		t.Fatalf("two-pass summary: %q", out)
	}
	var packets []struct {
		Source struct {
			Layers map[string][]string `json:"layers"`
		} `json:"_source"`
	}
	out := h.read("-Y", "mmt", "-T", "json", "-e", "mmt.type", "-e", "mmt.conn_id", "-e", "mmt.pkt_num")
	if err := json.Unmarshal([]byte(out), &packets); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"mmt.type": {"0x2a"}, "mmt.conn_id": {"0x01020304"}, "mmt.pkt_num": {"72623859790382856"}}
	if len(packets) != 1 || !reflect.DeepEqual(packets[0].Source.Layers, want) {
		t.Fatalf("unexpected MMT JSON: %s", out)
	}
}
